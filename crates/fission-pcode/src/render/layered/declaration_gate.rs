//! Whether a function printed with extra type facts reads and writes what it
//! did without them.
//!
//! A surface type name decides how C reads every access spelled through it:
//! the width and sign of a scalar, the stride of pointer arithmetic, and which
//! member a field name reaches. New type facts are therefore accepted only
//! when each statement is unchanged or is an access re-spelled as the field at
//! the same offset with the same type, every binding whose declaration changed
//! is used only in ways its declaration cannot affect, and everything declared
//! outside the function reads the same once type names are followed.

use super::aggregate_layouts::adopt_function_aggregate_layouts;
use super::print::{
    AggregateMembers, PreparedPrint, UnitDecl, UnitDeclarations, prepare_print, unit_declarations,
};
use super::surface_types::lookup_function_type_alias;
use super::variant_casts::insert_variant_casts;
use super::*;
use crate::render::printer::{
    peel_simple_deref_target, print_binding_type, surface_array_declarator,
};
use fission_midend_core::ir::{HirBinaryOp, HirUnaryOp};

/// What one of the two printed functions is compared by.
pub(crate) struct PrintedFunction<'a> {
    /// The tree the final surface is printed from.
    pub(crate) tree: &'a HirFunction,
    pub(crate) options: &'a MlilPreviewOptions,
    pub(crate) type_context: &'a NirTypeContext,
}

/// `Ok` when printing `candidate` changes no access compared with printing
/// `baseline`. Otherwise the type names that should be withdrawn, empty when
/// the difference cannot be laid to any name.
pub(crate) fn compare_printed_accesses(
    baseline: PrintedFunction<'_>,
    candidate: PrintedFunction<'_>,
) -> Result<(), BTreeSet<String>> {
    let pointer_bits = if candidate.options.is_64bit { 64 } else { 32 };
    let baseline = Declarations::of(&baseline);
    let candidate = Declarations::of(&candidate);
    Comparison {
        baseline: &baseline,
        candidate: &candidate,
        pointer_bits,
        removed: HashMap::new(),
        withdrawn: BTreeSet::new(),
    }
    .run()
}

/// The type a C declaration stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CType {
    base: CBase,
    stars: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CBase {
    Void,
    Bool,
    /// `signed` is `None` for plain `char`, whose sign the target chooses.
    Int {
        bits: u32,
        signed: Option<bool>,
    },
    Float(u32),
    Aggregate(String),
    Function,
    /// An array, or a name the output does not define: equal only to itself.
    Other(String),
}

struct Declared {
    ty: NirType,
    text: String,
    meaning: CType,
}

/// The declarations one printed function carries, as C reads them.
struct Declarations {
    body: HirFunction,
    typedefs: HashMap<String, String>,
    function_aliases: HashMap<String, String>,
    members: AggregateMembers,
    /// What the print emits before the function.
    unit: Vec<UnitDecl>,
    include_stdio: bool,
    variants: AggregateVariantTable,
    /// The width of the target's `long`.
    long_bits: u32,
    bindings: HashMap<String, Declared>,
    returns: Declared,
}

impl Declarations {
    fn of(function: &PrintedFunction<'_>) -> Self {
        let PreparedPrint {
            mut printable,
            mut decls,
            aggregate_typedefs,
            ..
        } = prepare_print(function.tree, function.options);
        adopt_function_aggregate_layouts(&mut printable, &mut decls, &aggregate_typedefs);
        insert_variant_casts(&mut printable, &aggregate_typedefs);
        let _variant_names = AggregateVariantScope::enter(aggregate_typedefs.variants.clone());
        let type_context = Some(function.type_context);
        let UnitDeclarations {
            blocks,
            type_names,
            members,
            include_stdio,
            ordinary,
        } = unit_declarations(
            &printable,
            decls,
            &aggregate_typedefs,
            function.options,
            type_context,
            PrintProfile::Hir,
        );
        strip_clashing_surface_types(&mut printable, &ordinary);
        let mut function_aliases = HashMap::new();
        let mut typedefs = HashMap::new();
        for (name, definition) in type_names {
            match lookup_function_type_alias(&name, function.options, type_context) {
                Some(function_type) => {
                    let spelled = render_function_type_definition(function_type, &name);
                    function_aliases.insert(name, spelled);
                }
                None => {
                    typedefs.insert(name, definition);
                }
            }
        }
        let format = function.options.format.to_ascii_uppercase();
        let windows = format.starts_with("PE") || format.contains("COFF");
        let long_bits = if function.options.is_64bit && !windows {
            64
        } else {
            32
        };
        let mut declarations = Self {
            long_bits,
            typedefs,
            function_aliases,
            members,
            unit: blocks,
            include_stdio,
            variants: aggregate_typedefs.variants.clone(),
            bindings: HashMap::new(),
            returns: Declared {
                ty: NirType::Unknown,
                text: String::new(),
                meaning: CType {
                    base: CBase::Void,
                    stars: 0,
                },
            },
            body: printable,
        };
        let body = &declarations.body;
        let bindings = body
            .params
            .iter()
            .chain(body.locals.iter())
            .map(|binding| {
                let surface =
                    c_surface_type_name(binding.surface_type_name.as_deref(), &binding.ty);
                let text = match surface_array_declarator(surface.as_deref()) {
                    Some((base, suffix)) => format!("{base} {suffix}]"),
                    None => print_binding_type(binding),
                };
                let declared = Declared {
                    ty: binding.ty.clone(),
                    meaning: declarations.meaning(&text, 0),
                    text,
                };
                (binding.name.clone(), declared)
            })
            .collect();
        let return_text =
            c_surface_type_name(body.surface_return_type_name.as_deref(), &body.return_type)
                .map_or_else(|| print_type(&body.return_type), |name| name.into_owned());
        let returns = Declared {
            ty: body.return_type.clone(),
            meaning: declarations.meaning(&return_text, 0),
            text: return_text,
        };
        declarations.bindings = bindings;
        declarations.returns = returns;
        declarations
    }

    /// The type `text` stands for, following the typedefs this output declares.
    fn meaning(&self, text: &str, depth: u8) -> CType {
        let other = |stars| CType {
            base: CBase::Other(text.to_string()),
            stars,
        };
        if text.contains('[') || depth > 16 {
            return other(0);
        }
        // A function pointer's parameters do not change how it is held.
        if text.contains('(') && !text.contains("__attribute__") {
            return CType {
                base: CBase::Function,
                stars: 1,
            };
        }
        let stars = text.matches('*').count();
        let words = text
            .split(|c: char| c.is_whitespace() || c == '*')
            .filter(|word| !matches!(*word, "" | "const" | "volatile" | "restrict" | "__restrict"))
            .collect::<Vec<_>>();
        let spelled = words.join(" ");
        let int = |bits, signed| CBase::Int {
            bits,
            signed: Some(signed),
        };
        let builtin = match spelled.as_str() {
            "void" => Some(CBase::Void),
            "bool" | "_Bool" => Some(CBase::Bool),
            "char" => Some(CBase::Int {
                bits: 8,
                signed: None,
            }),
            "signed char" | "int8_t" => Some(int(8, true)),
            "unsigned char" | "uchar" | "uint8_t" | "undefined1" => Some(int(8, false)),
            "short" | "short int" | "signed short" | "int16_t" => Some(int(16, true)),
            "unsigned short" | "ushort" | "uint16_t" | "undefined2" => Some(int(16, false)),
            "int" | "signed" | "signed int" | "int32_t" => Some(int(32, true)),
            "unsigned" | "unsigned int" | "uint" | "uint32_t" | "undefined4" => {
                Some(int(32, false))
            }
            "long long" | "signed long long" | "long long int" | "int64_t" => Some(int(64, true)),
            "unsigned long long"
            | "long long unsigned int"
            | "ulonglong"
            | "uint64_t"
            | "undefined8" => Some(int(64, false)),
            "long" | "long int" | "signed long" => Some(int(self.long_bits, true)),
            "unsigned long" | "long unsigned int" | "ulong" => Some(int(self.long_bits, false)),
            "__int128" => Some(int(128, true)),
            "unsigned __int128" => Some(int(128, false)),
            "float" => Some(CBase::Float(32)),
            "double" => Some(CBase::Float(64)),
            "long double" => Some(CBase::Float(80)),
            _ => None,
        };
        if let Some(base) = builtin {
            return CType { base, stars };
        }
        let (tagged, name) = match words.as_slice() {
            ["struct" | "union" | "enum", name] => (true, *name),
            [name] => (false, *name),
            _ => return other(stars),
        };
        if self.members.contains_key(name) || is_aggregate_type_name(name) {
            return CType {
                base: CBase::Aggregate(name.to_string()),
                stars,
            };
        }
        if !tagged {
            if self.function_aliases.contains_key(name) {
                return CType {
                    base: CBase::Function,
                    stars: stars + 1,
                };
            }
            if let Some(definition) = self.typedefs.get(name) {
                let mut meaning = self.meaning(definition, depth + 1);
                meaning.stars += stars;
                return meaning;
            }
        }
        CType {
            base: CBase::Other(spelled),
            stars,
        }
    }

    fn type_meaning(&self, ty: &NirType) -> CType {
        let _variant_names = AggregateVariantScope::enter(self.variants.clone());
        self.meaning(&print_type(ty), 0)
    }

    /// Every global and prototype of the unit, as C reads it. Struct
    /// definitions and typedefs are the spellings it is read through: a
    /// struct's size is in its name, members are compared access by access,
    /// and each use of a typedef is followed.
    fn declared_outside(&self) -> BTreeMap<(&'static str, &str), Vec<String>> {
        self.unit
            .iter()
            .filter_map(|block| match block {
                UnitDecl::Aggregates(_) | UnitDecl::Typedef { .. } => None,
                UnitDecl::Global { name, text } => {
                    Some((("object", name.as_str()), self.canonical(text)))
                }
                UnitDecl::Extern { name, text } => {
                    Some((("callee", name.as_str()), self.canonical(text)))
                }
            })
            .collect()
    }

    /// The tokens of `text` with each type name this output defines replaced by
    /// its definition, and each struct held by value followed by its members.
    fn canonical(&self, text: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        self.expand(text, "", 0, &mut tokens);
        let by_value = tokens
            .iter()
            .enumerate()
            .filter(|(at, word)| {
                *at > 0
                    && tokens[at - 1] == "struct"
                    && tokens.get(at + 1).is_none_or(|next| next != "*")
                    && self.members.contains_key(word.as_str())
            })
            .flat_map(|(_, word)| &self.members[word.as_str()])
            .map(|(offset, (_, c_type))| format!("{offset}:{c_type}"))
            .collect::<Vec<_>>();
        tokens.extend(by_value);
        tokens
    }

    fn expand(&self, text: &str, defining: &str, depth: u8, tokens: &mut Vec<String>) {
        for token in c_tokens(text) {
            let tagged = matches!(
                tokens.last().map(String::as_str),
                Some("struct" | "union" | "enum")
            );
            let definition = (!tagged && token != defining && depth < 16)
                .then(|| {
                    self.typedefs
                        .get(token)
                        .or_else(|| self.function_aliases.get(token))
                })
                .flatten();
            match definition {
                Some(definition) => self.expand(definition, token, depth + 1, tokens),
                None => tokens.push(token.to_string()),
            }
        }
    }

    /// `text` and every typedef name it goes through.
    fn names_behind(&self, text: &str, names: &mut BTreeSet<String>) {
        let mut pending = vec![text.to_string()];
        while let Some(text) = pending.pop() {
            crate::render::visit_c_identifiers(&text, |_, _, word| {
                if names.insert(word.to_string())
                    && let Some(definition) = self.typedefs.get(word)
                {
                    pending.push(definition.clone());
                }
            });
        }
    }
}

struct Comparison<'a> {
    baseline: &'a Declarations,
    candidate: &'a Declarations,
    pointer_bits: u32,
    /// Baseline address locals the candidate no longer declares, by name.
    removed: HashMap<String, &'a HirExpr>,
    withdrawn: BTreeSet<String>,
}

impl<'a> Comparison<'a> {
    fn run(mut self) -> Result<(), BTreeSet<String>> {
        let (baseline, candidate) = (self.baseline, self.candidate);
        let (old, new) = (&baseline.body, &candidate.body);
        for binding in old.params.iter().chain(old.locals.iter()) {
            if !candidate.bindings.contains_key(&binding.name) {
                let Some(initializer) =
                    binding.initializer.as_ref().filter(|init| is_address(init))
                else {
                    return Err(BTreeSet::new());
                };
                self.removed.insert(binding.name.clone(), initializer);
            }
        }
        if old.params.len() != new.params.len()
            || old
                .params
                .iter()
                .zip(&new.params)
                .any(|(a, b)| a.name != b.name)
            || old.has_unknown_arity_prototype != new.has_unknown_arity_prototype
            || old.variadic_fixed_arity != new.variadic_fixed_arity
        {
            return Err(BTreeSet::new());
        }

        // Every declaration first, so that each one at fault is named.
        let mut safe = true;
        for binding in new.params.iter().chain(new.locals.iter()) {
            let (Some(before), Some(after)) = (
                baseline.bindings.get(&binding.name),
                candidate.bindings.get(&binding.name),
            ) else {
                return Err(BTreeSet::new());
            };
            if self.declaration_changed(before, after)
                && !(self.same_value(&before.meaning, &after.meaning)
                    && UseCheck {
                        name: &binding.name,
                        ty: &after.ty,
                    }
                    .function(new))
            {
                safe = false;
                candidate.names_behind(&after.text, &mut self.withdrawn);
            }
        }
        let (before, after) = (&baseline.returns, &candidate.returns);
        if self.declaration_changed(before, after)
            && !self.same_value(&before.meaning, &after.meaning)
        {
            safe = false;
            candidate.names_behind(&after.text, &mut self.withdrawn);
        }
        // A global or a prototype declared another way changes what statements
        // using it do. No one binding is at fault, so every name goes.
        if baseline.include_stdio != candidate.include_stdio
            || baseline.declared_outside() != candidate.declared_outside()
        {
            safe = false;
            for declared in candidate.bindings.values().chain([&candidate.returns]) {
                candidate.names_behind(&declared.text, &mut self.withdrawn);
            }
        }

        let mut same_body = self.statements(&old.body, &new.body);
        for binding in new.locals.iter() {
            let before = old.locals.iter().find(|local| local.name == binding.name);
            same_body &= match (
                before.and_then(|local| local.initializer.as_ref()),
                binding.initializer.as_ref(),
            ) {
                (Some(before), Some(after)) => self.expr(before, after),
                (None, None) => true,
                _ => false,
            };
        }
        if safe && same_body {
            Ok(())
        } else {
            Err(self.withdrawn)
        }
    }

    fn declaration_changed(&self, before: &Declared, after: &Declared) -> bool {
        !same_type(&before.ty, &after.ty)
            || before.meaning != after.meaning
            // The printer reads a pointer's spelling to choose `*p` or a cast.
            || (after.meaning.stars > 0 && before.text != after.text)
    }

    /// Whether a value held in either type converts to the same bits.
    fn same_value(&self, before: &CType, after: &CType) -> bool {
        let is_word = |ty: &CType| {
            ty.stars > 0 || matches!(ty.base, CBase::Int { bits, .. } if bits == self.pointer_bits)
        };
        if before.stars > 0 || after.stars > 0 {
            is_word(before) && is_word(after)
        } else {
            before == after
        }
    }

    fn statements(&mut self, before: &[HirStmt], after: &[HirStmt]) -> bool {
        before.len() == after.len()
            && before
                .iter()
                .zip(after)
                .fold(true, |same, (a, b)| self.statement(a, b) && same)
    }

    fn statement(&mut self, before: &HirStmt, after: &HirStmt) -> bool {
        use HirStmt as S;
        match (before, after) {
            (S::Assign { lhs: a, rhs: x, .. }, S::Assign { lhs: b, rhs: y, .. }) => {
                let target = self.lvalue(a, b);
                self.expr(x, y) && target
            }
            (S::Expr(a, _), S::Expr(b, _)) | (S::Return(Some(a), _), S::Return(Some(b), _)) => {
                self.expr(a, b)
            }
            (
                S::VaStart {
                    va_list: a,
                    last_named_param: x,
                },
                S::VaStart {
                    va_list: b,
                    last_named_param: y,
                },
            ) => x == y && self.expr(a, b),
            (S::Block(a), S::Block(b)) => self.statements(a, b),
            (
                S::If {
                    cond: a,
                    then_body: x,
                    else_body: p,
                    ..
                },
                S::If {
                    cond: b,
                    then_body: y,
                    else_body: q,
                    ..
                },
            ) => self.expr(a, b) && self.statements(x, y) && self.statements(p, q),
            (
                S::While {
                    cond: a, body: x, ..
                },
                S::While {
                    cond: b, body: y, ..
                },
            )
            | (
                S::DoWhile {
                    cond: a, body: x, ..
                },
                S::DoWhile {
                    cond: b, body: y, ..
                },
            ) => self.expr(a, b) && self.statements(x, y),
            (
                S::For {
                    init: a,
                    cond: c,
                    update: u,
                    body: x,
                    ..
                },
                S::For {
                    init: b,
                    cond: d,
                    update: v,
                    body: y,
                    ..
                },
            ) => {
                let header = match (a, b) {
                    (Some(a), Some(b)) => self.statement(a, b),
                    (None, None) => true,
                    _ => false,
                } && match (c, d) {
                    (Some(c), Some(d)) => self.expr(c, d),
                    (None, None) => true,
                    _ => false,
                } && match (u, v) {
                    (Some(u), Some(v)) => self.statement(u, v),
                    (None, None) => true,
                    _ => false,
                };
                header && self.statements(x, y)
            }
            (
                S::Switch {
                    expr: a,
                    cases: x,
                    default: p,
                    ..
                },
                S::Switch {
                    expr: b,
                    cases: y,
                    default: q,
                    ..
                },
            ) => {
                self.expr(a, b)
                    && x.len() == y.len()
                    && x.iter()
                        .zip(y)
                        .all(|(a, b)| a.values == b.values && self.statements(&a.body, &b.body))
                    && self.statements(p, q)
            }
            (S::Label(a), S::Label(b)) | (S::Goto(a), S::Goto(b)) => a == b,
            (S::Return(None, _), S::Return(None, _))
            | (S::Break, S::Break)
            | (S::Continue, S::Continue) => true,
            _ => false,
        }
    }

    fn lvalue(&mut self, before: &HirLValue, after: &HirLValue) -> bool {
        use HirLValue as L;
        match (before, after) {
            (L::Var(a), L::Var(b)) => a == b,
            (L::Deref { ptr: a, ty: x }, L::Deref { ptr: b, ty: y }) => {
                same_type(x, y) && self.expr(a, b)
            }
            (
                L::Index {
                    base: a,
                    index: i,
                    elem_ty: x,
                },
                L::Index {
                    base: b,
                    index: j,
                    elem_ty: y,
                },
            ) => same_type(x, y) && self.expr(a, b) && self.expr(i, j),
            (
                L::FieldAccess {
                    base: a,
                    field_name: f,
                    offset: o,
                    ty: x,
                },
                L::FieldAccess {
                    base: b,
                    field_name: g,
                    offset: p,
                    ty: y,
                },
            ) => o == p && same_type(x, y) && self.same_member((a, f), (b, g), *o),
            (
                L::Deref { ptr, ty },
                L::FieldAccess {
                    base,
                    field_name,
                    offset,
                    ty: access,
                },
            ) => {
                let address = self.address(ptr);
                let was = self.baseline.type_meaning(ty);
                self.field_replaces(address, was, (base, field_name, *offset), access, false)
            }
            (
                L::Index {
                    base: array,
                    index,
                    elem_ty,
                },
                L::FieldAccess {
                    base,
                    field_name,
                    offset,
                    ty: access,
                },
            ) => {
                let address = self.element_address(array, index, elem_ty);
                let was = self.baseline.type_meaning(elem_ty);
                self.field_replaces(address, was, (base, field_name, *offset), access, false)
            }
            _ => false,
        }
    }

    fn expr(&mut self, before: &HirExpr, after: &HirExpr) -> bool {
        use HirExpr as E;
        match (before, after) {
            (E::Var(a), E::Var(b)) => a == b && !self.removed.contains_key(b),
            (E::AddressOfGlobal(a), E::AddressOfGlobal(b))
            | (E::AddressOfLocal(a), E::AddressOfLocal(b)) => a == b,
            (E::Const(a, x), E::Const(b, y)) => a == b && same_type(x, y),
            (E::Cast { ty: x, expr: a }, E::Cast { ty: y, expr: b }) => {
                same_type(x, y) && self.expr(a, b)
            }
            (
                E::Unary {
                    op: o,
                    expr: a,
                    ty: x,
                },
                E::Unary {
                    op: p,
                    expr: b,
                    ty: y,
                },
            ) => o == p && same_type(x, y) && self.expr(a, b),
            (
                E::Binary {
                    op: o,
                    lhs: a,
                    rhs: c,
                    ty: x,
                    ..
                },
                E::Binary {
                    op: p,
                    lhs: b,
                    rhs: d,
                    ty: y,
                    ..
                },
            ) => o == p && same_type(x, y) && self.expr(a, b) && self.expr(c, d),
            (
                E::Select {
                    cond: a,
                    then_expr: c,
                    else_expr: e,
                    ty: x,
                },
                E::Select {
                    cond: b,
                    then_expr: d,
                    else_expr: f,
                    ty: y,
                },
            ) => same_type(x, y) && self.expr(a, b) && self.expr(c, d) && self.expr(e, f),
            (
                E::Call {
                    target: a,
                    args: x,
                    ty: s,
                    ..
                },
                E::Call {
                    target: b,
                    args: y,
                    ty: t,
                    ..
                },
            ) => {
                a == b
                    && same_type(s, t)
                    && x.len() == y.len()
                    && x.iter()
                        .zip(y)
                        .fold(true, |same, (a, b)| self.expr(a, b) && same)
            }
            (E::Load { ptr: a, ty: x }, E::Load { ptr: b, ty: y }) => {
                same_type(x, y) && self.expr(a, b)
            }
            (E::PtrOffset { base: a, offset: o }, E::PtrOffset { base: b, offset: p }) => {
                o == p && self.expr(a, b)
            }
            (
                E::Index {
                    base: a,
                    index: i,
                    elem_ty: x,
                },
                E::Index {
                    base: b,
                    index: j,
                    elem_ty: y,
                },
            ) => same_type(x, y) && self.expr(a, b) && self.expr(i, j),
            (E::AggregateCopy { src: a, size: x }, E::AggregateCopy { src: b, size: y }) => {
                x == y && self.expr(a, b)
            }
            (
                E::FieldAccess {
                    base: a,
                    field_name: f,
                    offset: o,
                    ty: x,
                },
                E::FieldAccess {
                    base: b,
                    field_name: g,
                    offset: p,
                    ty: y,
                },
            ) => o == p && same_type(x, y) && self.same_member((a, f), (b, g), *o),
            (
                E::Load { ptr, ty },
                E::FieldAccess {
                    base,
                    field_name,
                    offset,
                    ty: access,
                },
            ) => {
                let address = self.address(ptr);
                let was = self.read_type(ptr, ty);
                self.field_replaces(address, was, (base, field_name, *offset), access, true)
            }
            (
                E::Index {
                    base: array,
                    index,
                    elem_ty,
                },
                E::FieldAccess {
                    base,
                    field_name,
                    offset,
                    ty: access,
                },
            ) => {
                let address = self.element_address(array, index, elem_ty);
                let was = self.read_type(array, elem_ty);
                self.field_replaces(address, was, (base, field_name, *offset), access, true)
            }
            _ => false,
        }
    }

    /// Both sides name a field: it must be the same object's, declared alike.
    fn same_member(
        &mut self,
        (before, before_name): (&HirExpr, &str),
        (after, after_name): (&HirExpr, &str),
        offset: u32,
    ) -> bool {
        let same_object = self.expr(strip_casts(before), strip_casts(after));
        let was = member_type(self.baseline, before, offset, before_name);
        let is = member_type(self.candidate, after, offset, after_name);
        let same = same_object && was == is;
        if !same {
            self.blame(after);
        }
        same
    }

    /// The type a baseline read through `ptr` has. The printer may write `*x`
    /// or `x[i]`, leaving the sign of the value to the declaration of `x`.
    fn read_type(&self, ptr: &HirExpr, access_ty: &NirType) -> CType {
        let access = self.baseline.type_meaning(access_ty);
        let pointee = peel_simple_deref_target(ptr)
            .and_then(|name| self.baseline.bindings.get(name))
            .filter(|declared| declared.meaning.stars == 1)
            .map(|declared| CType {
                stars: 0,
                base: declared.meaning.base.clone(),
            });
        match pointee {
            Some(pointee)
                if matches!(pointee.base, CBase::Int { .. })
                    && self.width(&pointee) == self.width(&access) =>
            {
                pointee
            }
            _ => access,
        }
    }

    /// A read or write of a `was` at `address` re-spelled as a field: it must
    /// be that object's field at that offset, declared with that type.
    fn field_replaces(
        &mut self,
        address: Option<(String, i64)>,
        was: CType,
        (base, field_name, offset): (&HirExpr, &str, u32),
        new_ty: &NirType,
        is_read: bool,
    ) -> bool {
        let same_place = matches!(
            (address, strip_casts(base)),
            (Some((name, at)), HirExpr::Var(base)) if name == *base && at == i64::from(offset)
        );
        let same = same_place
            && self.width(&was) == self.width(&self.candidate.type_meaning(new_ty))
            && member_type(self.candidate, base, offset, field_name).is_some_and(|member| {
                // A read takes the member's type; a write converts to it, which
                // between integers and pointers of one width keeps the bits.
                if is_read {
                    member == was
                } else {
                    let scalar = |ty: &CType| ty.stars > 0 || matches!(ty.base, CBase::Int { .. });
                    member == was
                        || (scalar(&member)
                            && scalar(&was)
                            && self.width(&member) == self.width(&was))
                }
            });
        if !same {
            self.blame(base);
        }
        same
    }

    fn blame(&mut self, base: &HirExpr) {
        if let HirExpr::Var(name) = strip_casts(base)
            && let Some(declared) = self.candidate.bindings.get(name)
        {
            self.candidate
                .names_behind(&declared.text, &mut self.withdrawn);
        }
    }

    fn width(&self, ty: &CType) -> Option<u32> {
        if ty.stars > 0 {
            return Some(self.pointer_bits);
        }
        match ty.base {
            CBase::Int { bits, .. } | CBase::Float(bits) => Some(bits),
            CBase::Bool => Some(8),
            _ => None,
        }
    }

    /// The binding and byte offset a baseline address expression names.
    fn address(&self, expr: &HirExpr) -> Option<(String, i64)> {
        match expr {
            HirExpr::Var(name) => match self.removed.get(name) {
                Some(initializer) => self.address(initializer),
                None => Some((name.clone(), 0)),
            },
            HirExpr::Cast { ty, expr } if self.keeps_address(ty) => self.address(expr),
            HirExpr::PtrOffset { base, offset } => {
                self.address(base).map(|(name, at)| (name, at + offset))
            }
            // Adding to an integer counts bytes; adding to a pointer does not.
            HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs,
                rhs,
                ..
            } => match (lhs.as_ref(), rhs.as_ref()) {
                (HirExpr::Var(name), HirExpr::Const(offset, _))
                    if self
                        .baseline
                        .bindings
                        .get(name)
                        .is_some_and(|declared| declared.meaning.stars == 0) =>
                {
                    Some((name.clone(), *offset))
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn element_address(
        &self,
        array: &HirExpr,
        index: &HirExpr,
        elem_ty: &NirType,
    ) -> Option<(String, i64)> {
        let HirExpr::Const(index, _) = index else {
            return None;
        };
        let size = i64::from(self.width(&self.baseline.type_meaning(elem_ty))? / 8);
        let (name, at) = self.address(array)?;
        Some((name, at.checked_add(index.checked_mul(size)?)?))
    }

    fn keeps_address(&self, ty: &NirType) -> bool {
        matches!(ty, NirType::Ptr(_))
            || matches!(ty, NirType::Int { bits, .. } if *bits == self.pointer_bits)
    }
}

/// The declared type of the member `name` at `offset` of the object `base`
/// points to, when the definition `base`'s declaration reaches has it.
fn member_type(
    declarations: &Declarations,
    base: &HirExpr,
    offset: u32,
    name: &str,
) -> Option<CType> {
    let declared = match base {
        HirExpr::Cast { ty, .. } => declarations.type_meaning(ty),
        HirExpr::Var(name) => {
            let declared = declarations.bindings.get(name)?;
            // The printer writes `->` or `.` by the recovered type.
            if matches!(declared.ty, NirType::Ptr(_)) != (declared.meaning.stars == 1) {
                return None;
            }
            declared.meaning.clone()
        }
        _ => return None,
    };
    let CBase::Aggregate(aggregate) = declared.base else {
        return None;
    };
    if declared.stars > 1 {
        return None;
    }
    let (member, c_type) = declarations.members.get(&aggregate)?.get(&offset)?;
    (member == name).then(|| declarations.meaning(c_type, 0))
}

/// The words and punctuation of a C declaration.
fn c_tokens(text: &str) -> impl Iterator<Item = &str> {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut rest = text;
    std::iter::from_fn(move || {
        rest = rest.trim_start();
        let first = rest.chars().next()?;
        let length = if is_word(first) {
            rest.find(|c| !is_word(c)).unwrap_or(rest.len())
        } else {
            first.len_utf8()
        };
        let (token, after) = rest.split_at(length);
        rest = after;
        Some(token)
    })
}

/// Whether two recovered types print alike, aggregate member names aside.
fn same_type(before: &NirType, after: &NirType) -> bool {
    match (before, after) {
        (NirType::Ptr(a), NirType::Ptr(b)) => same_type(a, b),
        (NirType::Aggregate { size: a, .. }, NirType::Aggregate { size: b, .. }) => a == b,
        _ => before == after,
    }
}

fn strip_casts(mut expr: &HirExpr) -> &HirExpr {
    while let HirExpr::Cast { expr: inner, .. } = expr {
        expr = inner;
    }
    expr
}

/// Whether dropping a local initialized with `expr` drops no effect.
fn is_address(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::Var(_) | HirExpr::Const(_, _) => true,
        HirExpr::Cast { expr, .. } | HirExpr::PtrOffset { base: expr, .. } => is_address(expr),
        HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => is_address(lhs) && is_address(rhs),
        _ => false,
    }
}

/// Where an expression's value goes: somewhere that takes its bits whatever it
/// is declared as, or somewhere C reads it according to its declaration.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Value,
    Typed,
}

/// Whether a function uses `name` only in ways its declaration cannot affect.
struct UseCheck<'a> {
    name: &'a str,
    ty: &'a NirType,
}

impl UseCheck<'_> {
    fn function(&self, function: &HirFunction) -> bool {
        function
            .locals
            .iter()
            .filter_map(|local| local.initializer.as_ref())
            .all(|initializer| self.expr(initializer, Use::Value))
            && self.statements(&function.body)
    }

    fn statements(&self, statements: &[HirStmt]) -> bool {
        statements.iter().all(|statement| self.statement(statement))
    }

    fn statement(&self, statement: &HirStmt) -> bool {
        match statement {
            HirStmt::Assign { lhs, rhs, .. } => {
                self.expr(rhs, Use::Value)
                    && match lhs {
                        HirLValue::Var(_) => true,
                        HirLValue::Deref { ptr, .. } => self.deref(ptr),
                        HirLValue::Index { base, index, .. } => {
                            self.expr(base, Use::Typed) && self.expr(index, Use::Typed)
                        }
                        HirLValue::FieldAccess { base, .. } => self.field_base(base),
                    }
            }
            HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => self.expr(expr, Use::Value),
            HirStmt::VaStart { va_list, .. } => self.expr(va_list, Use::Typed),
            HirStmt::Block(body) => self.statements(body),
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.expr(cond, Use::Value)
                    && self.statements(then_body)
                    && self.statements(else_body)
            }
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
                self.expr(cond, Use::Value) && self.statements(body)
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                init.as_ref().is_none_or(|init| self.statement(init))
                    && cond.as_ref().is_none_or(|cond| self.expr(cond, Use::Value))
                    && update.as_ref().is_none_or(|update| self.statement(update))
                    && self.statements(body)
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.expr(expr, Use::Typed)
                    && cases.iter().all(|case| self.statements(&case.body))
                    && self.statements(default)
            }
            HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Return(None, _)
            | HirStmt::Break
            | HirStmt::Continue => true,
        }
    }

    /// The printer may write `*(T *)x` as `*x`, leaving the width to the
    /// declaration of `x`.
    fn deref(&self, ptr: &HirExpr) -> bool {
        peel_simple_deref_target(ptr) != Some(self.name) && self.expr(ptr, Use::Typed)
    }

    /// A field access names its member; the comparison checks which one.
    fn field_base(&self, base: &HirExpr) -> bool {
        matches!(strip_casts(base), HirExpr::Var(_)) || self.expr(base, Use::Typed)
    }

    fn expr(&self, expr: &HirExpr, used: Use) -> bool {
        match expr {
            HirExpr::Var(name) => name != self.name || used == Use::Value,
            HirExpr::AddressOfLocal(name) => name != self.name,
            HirExpr::AddressOfGlobal(_) | HirExpr::Const(_, _) => true,
            // A cast that is printed converts the bits; one to the declared
            // type is left out, and one to a wider or floating type depends on
            // the declared sign or kind.
            HirExpr::Cast { ty, expr } => match expr.as_ref() {
                HirExpr::Var(name)
                    if name == self.name
                        && ty != self.ty
                        && matches!(
                            ty,
                            NirType::Ptr(_) | NirType::Bool | NirType::Int { bits: 0..=64, .. }
                        ) =>
                {
                    true
                }
                HirExpr::Var(name) if name == self.name => used == Use::Value && ty == self.ty,
                _ => self.expr(expr, Use::Typed),
            },
            HirExpr::Unary { op, expr, .. } => self.expr(
                expr,
                if *op == HirUnaryOp::Not {
                    Use::Value
                } else {
                    Use::Typed
                },
            ),
            HirExpr::Binary { op, lhs, rhs, .. } => {
                let used = if matches!(
                    op,
                    HirBinaryOp::Eq
                        | HirBinaryOp::Ne
                        | HirBinaryOp::LogicalAnd
                        | HirBinaryOp::LogicalOr
                ) {
                    Use::Value
                } else {
                    Use::Typed
                };
                self.expr(lhs, used) && self.expr(rhs, used)
            }
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.expr(cond, Use::Value)
                    && self.expr(then_expr, used)
                    && self.expr(else_expr, used)
            }
            HirExpr::Call { target, args, .. } => {
                let mut called = false;
                crate::render::visit_c_identifiers(target, |_, _, word| {
                    called |= word == self.name
                });
                !called && args.iter().all(|arg| self.expr(arg, Use::Value))
            }
            HirExpr::Load { ptr, .. } => self.deref(ptr),
            // A non-zero offset is printed through `uint8_t *`.
            HirExpr::PtrOffset { base, offset } => match strip_casts(base) {
                HirExpr::Var(_) if *offset != 0 => true,
                _ => self.expr(base, used),
            },
            HirExpr::Index { base, index, .. } => {
                self.expr(base, Use::Typed) && self.expr(index, Use::Typed)
            }
            HirExpr::FieldAccess { base, .. } => self.field_base(base),
            HirExpr::AggregateCopy { src, .. } => self.expr(src, Use::Typed),
        }
    }
}

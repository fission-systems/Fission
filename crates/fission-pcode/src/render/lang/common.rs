//! What the non-C emitters need to know about a function before printing it:
//! the symbols it uses from outside, and their types.

use super::super::{
    HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirType,
    has_unknown_arity_declaration, referenced_global_decls,
};
use super::types::{Scalar, TypeEnv};
use fission_signatures::{
    SIGNATURE_RESOURCES, canonical_variadic_runtime_symbol, is_known_variadic_runtime_symbol,
    printf_style_format_string_arg_index,
};
use std::collections::{BTreeMap, BTreeSet};

/// A function this one calls, typed from its first call site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Callee {
    pub params: Vec<Scalar>,
    /// The parameter types came from API signature tables loaded through
    /// `SIGNATURE_RESOURCES` from a resource bundle or embedded data.
    pub from_signature_data: bool,
    pub ret: Scalar,
    /// Called with a variable argument list: a known variadic runtime
    /// function, or one called with different argument counts.
    pub variadic: bool,
    /// For a known variadic function, how many leading parameters are fixed.
    pub fixed: usize,
}

/// A function prepared for a non-C emitter.
pub(crate) struct Prepared {
    pub function: HirFunction,
    pub env: TypeEnv,
    /// File-scope objects the body names, with their types.
    pub globals: BTreeMap<String, NirType>,
    /// Functions the body calls, other than itself and opaque pointers.
    pub callees: BTreeMap<String, Callee>,
    /// True when the C print would only declare this function: its parameter
    /// list is unknown, so it has no body to print.
    pub declaration_only: bool,
}

/// Mirror what the C print does before printing (see
/// `render_hir_function_with_provenance`): the same global declarations, and
/// no body for a function whose parameters are unknown.
pub(crate) fn prepare(hir: &HirFunction, options: &MlilPreviewOptions) -> Prepared {
    let mut function = hir.clone();
    let declaration_only = has_unknown_arity_declaration(hir);
    if declaration_only {
        function.body.clear();
        function.locals.clear();
    }
    let mut globals = referenced_global_decls(&function, options);
    function
        .locals
        .retain(|binding| !globals.contains_key(&binding.name));
    // A name the body reads that nothing declares is still storage outside
    // this function (the C print would leave it undeclared and not compile);
    // declare it with the machine word so the other languages can say so.
    let declared: BTreeSet<&str> = function
        .params
        .iter()
        .chain(&function.locals)
        .map(|binding| binding.name.as_str())
        .collect();
    let mut undeclared = BTreeSet::new();
    for_each_expr_in_function(&function, &mut |expr| {
        if let HirExpr::Var(name) | HirExpr::AddressOfGlobal(name) | HirExpr::AddressOfLocal(name) =
            expr
            && !fission_midend_core::ir::is_string_literal_name(name)
            && !declared.contains(name.as_str())
        {
            undeclared.insert(name.clone());
        }
    });
    for_each_lvalue_var(&function.body, &mut |name| {
        if !declared.contains(name) {
            undeclared.insert(name.to_string());
        }
    });
    let word = if function.is_64bit {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    } else {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    };
    for name in undeclared {
        globals.entry(name).or_insert_with(|| word.clone());
    }
    let env = TypeEnv::new(&function, globals.iter());
    let callees = collect_callees(&function, &env);
    // A name the body calls is a function, even where it is also read as a
    // value: one symbol cannot be declared both ways.
    globals.retain(|name, _| !callees.contains_key(name) && *name != function.name);
    Prepared {
        function,
        env,
        globals,
        callees,
        declaration_only,
    }
}

fn collect_callees(function: &HirFunction, env: &TypeEnv) -> BTreeMap<String, Callee> {
    let mut callees: BTreeMap<String, Callee> = BTreeMap::new();
    for_each_expr_in_function(function, &mut |expr| {
        let HirExpr::Call {
            target, args, ty, ..
        } = expr
        else {
            return;
        };
        if fission_midend_core::labels::is_transfer_through_pointer(target)
            || *target == function.name
        {
            return;
        }
        let params: Vec<Scalar> = args.iter().map(|arg| env.of(arg)).collect();
        let ret = match ty {
            NirType::Unknown => Scalar::U64,
            other => env.scalar(other),
        };
        match callees.get_mut(target) {
            Some(existing) => {
                if existing.params.len() != params.len() {
                    existing.variadic = true;
                    existing.fixed = existing.fixed.min(params.len());
                }
            }
            None => {
                if let Some(callee) = signature_data_callee(target, params.len(), ret, env) {
                    callees.insert(target.clone(), callee);
                    return;
                }
                let known_variadic = is_known_variadic_runtime_symbol(target);
                let fixed = if known_variadic {
                    printf_style_format_string_arg_index(target)
                        .map(|index| index + 1)
                        .unwrap_or(1)
                        .min(params.len())
                } else {
                    params.len()
                };
                callees.insert(
                    target.clone(),
                    Callee {
                        params,
                        from_signature_data: false,
                        ret,
                        variadic: known_variadic,
                        fixed,
                    },
                );
            }
        }
    });
    callees
}

/// A callee's prototype from the API signature data, when the data knows the
/// function, agrees with this call site's argument count (or is variadic and
/// the site passes at least the fixed part), and names every parameter in a
/// type this module can represent.
///
/// The data is the same the C print reads for variadic runtime functions.
/// The return type stays the call site's: a `void` record says nothing about
/// what the tree does with the register afterwards.
fn signature_data_callee(target: &str, arity: usize, ret: Scalar, env: &TypeEnv) -> Option<Callee> {
    let is_64bit = env.pointer_bits == 64;
    let signature = SIGNATURE_RESOURCES
        .api_signature_for_bitness(target, is_64bit)
        .or_else(|| {
            SIGNATURE_RESOURCES
                .api_signature_for_bitness(&canonical_variadic_runtime_symbol(target), is_64bit)
        })?;
    let variadic = signature.is_variadic || is_known_variadic_runtime_symbol(target);
    let fixed = signature.params.len();
    if (variadic && arity < fixed) || (!variadic && arity != fixed) {
        return None;
    }
    let params = signature
        .params
        .iter()
        .map(|param| c_type_name_scalar(&param.type_name, env))
        .collect::<Option<Vec<_>>>()?;
    Some(Callee {
        params,
        from_signature_data: true,
        ret,
        variadic,
        fixed,
    })
}

/// The representation of a C or Windows type name as the signature data
/// spells it, or `None` for one this module does not know.
pub(crate) fn c_type_name_scalar(name: &str, env: &TypeEnv) -> Option<Scalar> {
    let name = name
        .split_whitespace()
        .filter(|word| !matches!(*word, "const" | "volatile" | "struct" | "enum"))
        .collect::<Vec<_>>()
        .join(" ");
    if name.ends_with('*') || name.ends_with(']') {
        return Some(Scalar::Ptr { stride: 1 });
    }
    let int = |bits: u32, signed: bool| Some(Scalar::Int { bits, signed });
    let word = env.pointer_bits;
    match name.as_str() {
        "char" | "signed char" | "CHAR" | "INT8" | "int8_t" | "CCHAR" => int(8, true),
        "unsigned char" | "uchar" | "BYTE" | "UCHAR" | "UINT8" | "uint8_t" | "BOOLEAN" => {
            int(8, false)
        }
        "short" | "SHORT" | "INT16" | "int16_t" => int(16, true),
        "unsigned short" | "ushort" | "WORD" | "USHORT" | "UINT16" | "uint16_t" | "WCHAR"
        | "wchar_t" | "ATOM" | "LANGID" => int(16, false),
        "int" | "INT" | "LONG" | "INT32" | "LONG32" | "BOOL" | "int32_t" | "HRESULT"
        | "NTSTATUS" | "errno_t" => int(32, true),
        "unsigned int" | "unsigned" | "uint" | "UINT" | "DWORD" | "ULONG" | "UINT32"
        | "ULONG32" | "DWORD32" | "uint32_t" | "COLORREF" | "LCID" | "ACCESS_MASK" => {
            int(32, false)
        }
        "long long" | "LONGLONG" | "INT64" | "LONG64" | "int64_t" | "__int64" => int(64, true),
        "unsigned long long" | "ULONGLONG" | "UINT64" | "ULONG64" | "DWORD64" | "QWORD"
        | "uint64_t" => int(64, false),
        "size_t" | "SIZE_T" | "ULONG_PTR" | "UINT_PTR" | "DWORD_PTR" | "uintptr_t" | "WPARAM" => {
            int(word, false)
        }
        "ssize_t" | "SSIZE_T" | "LONG_PTR" | "INT_PTR" | "intptr_t" | "ptrdiff_t" | "LPARAM"
        | "LRESULT" => int(word, true),
        "float" | "FLOAT" => Some(Scalar::Float { bits: 32 }),
        "double" | "DOUBLE" => Some(Scalar::Float { bits: 64 }),
        "bool" | "_Bool" => Some(Scalar::Bool),
        // Handles, and the Windows pointer typedefs over a type named here
        // (`PDWORD`, `LPCSTR`, `PVOID`); a `P` name over anything else may be
        // a structure passed by value (`POINT`), so it is left unknown.
        "HANDLE" | "PVOID" | "LPVOID" | "LPCVOID" => Some(Scalar::Ptr { stride: 1 }),
        other
            if other.len() > 1
                && other.starts_with('H')
                && other
                    .chars()
                    .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit()) =>
        {
            Some(Scalar::Ptr { stride: 1 })
        }
        other => {
            let rest = other
                .strip_prefix("LP")
                .or_else(|| other.strip_prefix('P'))?;
            let rest = rest
                .strip_prefix('C')
                .filter(|rest| rest.ends_with("STR"))
                .unwrap_or(rest);
            (rest.ends_with("STR") || c_type_name_scalar(rest, env).is_some())
                .then_some(Scalar::Ptr { stride: 1 })
        }
    }
}

/// Non-C emitters are scalar-only. Include typed lvalues, not just reads,
/// since a vector store may have no typed expression on its address path.
pub(super) fn function_has_vector_types(function: &HirFunction) -> bool {
    function_has_type(function, &NirType::contains_vector)
}

/// Whether any declaration, lvalue or expression of `function` has a type
/// `has` accepts.
pub(super) fn function_has_type(function: &HirFunction, has: &dyn Fn(&NirType) -> bool) -> bool {
    fn lvalue_has(lhs: &HirLValue, has: &dyn Fn(&NirType) -> bool) -> bool {
        match lhs {
            HirLValue::Var(_) => false,
            HirLValue::Deref { ty, .. }
            | HirLValue::FieldAccess { ty, .. }
            | HirLValue::Index { elem_ty: ty, .. } => has(ty),
        }
    }
    fn stmts_have(stmts: &[HirStmt], has: &dyn Fn(&NirType) -> bool) -> bool {
        stmts.iter().any(|stmt| match stmt {
            HirStmt::Assign { lhs, .. } => lvalue_has(lhs, has),
            HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                stmts_have(body, has)
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => stmts_have(then_body, has) || stmts_have(else_body, has),
            HirStmt::Switch { cases, default, .. } => {
                cases.iter().any(|case| stmts_have(&case.body, has)) || stmts_have(default, has)
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                init.as_ref()
                    .is_some_and(|s| stmts_have(std::slice::from_ref(&**s), has))
                    || update
                        .as_ref()
                        .is_some_and(|s| stmts_have(std::slice::from_ref(&**s), has))
                    || stmts_have(body, has)
            }
            _ => false,
        })
    }
    if has(&function.return_type)
        || function
            .params
            .iter()
            .chain(&function.locals)
            .any(|b| has(&b.ty))
        || stmts_have(&function.body, has)
    {
        return true;
    }
    let mut found = false;
    for_each_expr_in_function(function, &mut |expr| {
        found |= has(&fission_midend_core::expr_type(expr));
    });
    found
}

/// Visit every expression in the body and the local initializers, outer
/// before inner, in source order.
pub(crate) fn for_each_expr_in_function(function: &HirFunction, visit: &mut impl FnMut(&HirExpr)) {
    for binding in &function.locals {
        if let Some(initializer) = &binding.initializer {
            for_each_expr(initializer, visit);
        }
    }
    for_each_expr_in_stmts(&function.body, visit);
}

fn for_each_expr_in_stmts(stmts: &[HirStmt], visit: &mut impl FnMut(&HirExpr)) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                for_each_expr_in_lvalue(lhs, visit);
                for_each_expr(rhs, visit);
            }
            HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => for_each_expr(expr, visit),
            HirStmt::VaStart { va_list, .. } => for_each_expr(va_list, visit),
            HirStmt::Block(body) => for_each_expr_in_stmts(body, visit),
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                for_each_expr(expr, visit);
                for case in cases {
                    for_each_expr_in_stmts(&case.body, visit);
                }
                for_each_expr_in_stmts(default, visit);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                for_each_expr(cond, visit);
                for_each_expr_in_stmts(then_body, visit);
                for_each_expr_in_stmts(else_body, visit);
            }
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
                for_each_expr(cond, visit);
                for_each_expr_in_stmts(body, visit);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    for_each_expr_in_stmts(std::slice::from_ref(&**init), visit);
                }
                if let Some(cond) = cond {
                    for_each_expr(cond, visit);
                }
                if let Some(update) = update {
                    for_each_expr_in_stmts(std::slice::from_ref(&**update), visit);
                }
                for_each_expr_in_stmts(body, visit);
            }
            HirStmt::Return(None, _)
            | HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

fn for_each_expr_in_lvalue(lvalue: &HirLValue, visit: &mut impl FnMut(&HirExpr)) {
    match lvalue {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, .. } => for_each_expr(ptr, visit),
        HirLValue::Index { base, index, .. } => {
            for_each_expr(base, visit);
            for_each_expr(index, visit);
        }
        HirLValue::FieldAccess { base, .. } => for_each_expr(base, visit),
    }
}

fn for_each_lvalue_var(stmts: &[HirStmt], visit: &mut impl FnMut(&str)) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                ..
            } => visit(name),
            HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                for_each_lvalue_var(body, visit)
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                for_each_lvalue_var(then_body, visit);
                for_each_lvalue_var(else_body, visit);
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    for_each_lvalue_var(std::slice::from_ref(&**init), visit);
                }
                if let Some(update) = update {
                    for_each_lvalue_var(std::slice::from_ref(&**update), visit);
                }
                for_each_lvalue_var(body, visit);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    for_each_lvalue_var(&case.body, visit);
                }
                for_each_lvalue_var(default, visit);
            }
            _ => {}
        }
    }
}

/// Visit `expr` and every expression inside it, outer first.
pub(crate) fn for_each_expr(expr: &HirExpr, visit: &mut impl FnMut(&HirExpr)) {
    let mut stack = vec![expr];
    while let Some(expr) = stack.pop() {
        visit(expr);
        let mut children: Vec<&HirExpr> = Vec::new();
        match expr {
            HirExpr::Var(_)
            | HirExpr::AddressOfGlobal(_)
            | HirExpr::AddressOfLocal(_)
            | HirExpr::Const(..) => {}
            HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => children.push(expr),
            HirExpr::Binary { lhs, rhs, .. } => children.extend([&**lhs, &**rhs]),
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => children.extend([&**cond, &**then_expr, &**else_expr]),
            HirExpr::Call { args, .. } => children.extend(args.iter()),
            HirExpr::Load { ptr, .. } => children.push(ptr),
            HirExpr::PtrOffset { base, .. } | HirExpr::FieldAccess { base, .. } => {
                children.push(base)
            }
            HirExpr::Index { base, index, .. } => children.extend([&**base, &**index]),
            HirExpr::AggregateCopy { src, .. } => children.push(src),
        }
        // Reverse so the first child is visited first.
        stack.extend(children.into_iter().rev());
    }
}

/// The bytes of a string literal as the pipeline names it -- a Rust
/// `escape_default` spelling inside double quotes, `L`/`u`-prefixed for
/// UTF-16 -- with its terminator. Narrow literals use UTF-8 bytes, while
/// wide literals use little-endian UTF-16 code units. Returns `None` for
/// names that cannot be decoded as literals.
pub(crate) fn decode_string_literal(name: &str) -> Option<Vec<u8>> {
    use fission_midend_core::ir::{
        StringLiteralWidth, string_literal_escaped_text, string_literal_width,
    };
    let width = string_literal_width(name)?;
    let inner = string_literal_escaped_text(name)?;
    let mut text = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            text.push(ch);
            continue;
        }
        match chars.next()? {
            'n' => text.push('\n'),
            't' => text.push('\t'),
            'r' => text.push('\r'),
            '0' => text.push('\0'),
            '\\' => text.push('\\'),
            '\'' => text.push('\''),
            '"' => text.push('"'),
            'x' => {
                let hex: String = [chars.next()?, chars.next()?].iter().collect();
                text.push(char::from(u8::from_str_radix(&hex, 16).ok()?));
            }
            'u' => {
                if chars.next()? != '{' {
                    return None;
                }
                let mut hex = String::new();
                for ch in chars.by_ref() {
                    if ch == '}' {
                        break;
                    }
                    hex.push(ch);
                }
                text.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
            }
            _ => return None,
        }
    }
    Some(match width {
        StringLiteralWidth::Narrow => text.bytes().chain([0]).collect(),
        StringLiteralWidth::Utf16 => text
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect(),
    })
}

/// Whether the C print declares this function `void`.
pub(crate) fn is_c_void(function: &HirFunction) -> bool {
    function
        .surface_return_type_name
        .as_deref()
        .is_some_and(|name| name.trim() == "void")
}

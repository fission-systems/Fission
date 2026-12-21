//! The declarations a function's C output needs for the type names it uses
//! that C does not define (#2765).
//!
//! A function's output is read and compiled on its own: `code` is the one
//! output surface (ADR 0015), and every consumer sees it without
//! `decomp --project`'s unit prelude. So, like the aggregate typedefs, globals
//! and `extern`s it already carries, it declares the
//! [`OUTPUT_TYPE_DECLARATIONS`] names its own text uses, and no others.
//!
//! What the text uses is read from the text ([`visit_c_identifiers`]).
//! These names reach it from `print_type`, from debug-info surface names, from
//! signature strings in `extern` prototypes and from aggregate member types,
//! and only the printed text sees all of them. Which names are *not* types
//! there comes from the tree instead ([`ordinary_names`]): a function, a
//! parameter or an object may be called `uint`, and declaring the type too
//! would clash with it.

use super::super::c_text::visit_c_identifiers;
use super::super::printer::{
    OUTPUT_TYPE_DECLARATIONS, OutputTypeDeclaration, output_type_declaration_line,
};
use super::HirFunction;
use fission_midend_core::ir::sanitize_c_identifier;
use std::collections::{BTreeSet, HashSet};

/// The words `<stdbool.h>` defines as macros besides `bool`. A macro ignores
/// scope, so the header would rewrite any name spelled this way.
const STDBOOL_VALUE_MACROS: [&str; 2] = ["true", "false"];

/// The `<stdio.h>` types a function's own output includes the header for,
/// which [`OUTPUT_TYPE_DECLARATIONS`] leaves out: `decomp --project`'s one
/// prelude has no `<stdio.h>`, whose prototypes would contradict the ones the
/// unit infers from calls. `FILE` has its own signals (a `FILE` spelling, a
/// call to a stdio function). A spelling of `fpos_t` carries its definition in
/// place of the name (#2781), so a prototype that names it, as a declared
/// signature can, has nothing else to define it.
const STDIO_TYPE_NAMES: [&str; 1] = ["fpos_t"];

/// The names `hir`'s output declares as functions or objects: the function
/// itself (as written and as printed), its parameters and locals, and the
/// file-scope names in `file_scope` (the globals and callees it declares).
pub(super) fn ordinary_names<'a>(
    hir: &HirFunction,
    file_scope: impl IntoIterator<Item = &'a String>,
) -> HashSet<String> {
    let own = [hir.name.clone(), sanitize_c_identifier(&hir.name)];
    hir.params
        .iter()
        .chain(&hir.locals)
        .map(|binding| binding.name.clone())
        .chain(own)
        .chain(file_scope.into_iter().cloned())
        .collect()
}

/// What `texts` name: [`OUTPUT_TYPE_DECLARATIONS`] entries by index, whether
/// `true` or `false` at all, and which of [`STDIO_TYPE_NAMES`].
#[derive(Default)]
struct NamedInTexts {
    used: BTreeSet<usize>,
    names_a_stdbool_value: bool,
    stdio_types: BTreeSet<&'static str>,
}

fn scan_texts<'a>(texts: impl IntoIterator<Item = &'a str>) -> NamedInTexts {
    let mut named = NamedInTexts::default();
    for text in texts {
        visit_c_identifiers(text, |_, _, name| {
            named.names_a_stdbool_value |= STDBOOL_VALUE_MACROS.contains(&name);
            named.used.extend(table_index(name));
            named.stdio_types.extend(
                STDIO_TYPE_NAMES
                    .iter()
                    .find(|stdio_type| **stdio_type == name),
            );
        });
    }
    named
}

/// The headers in [`OUTPUT_TYPE_DECLARATIONS`] that define one of `names`.
fn headers_defining(names: &HashSet<String>) -> impl Iterator<Item = &'static str> + '_ {
    OUTPUT_TYPE_DECLARATIONS
        .iter()
        .filter(|(name, _)| names.contains(*name))
        .filter_map(|(_, declaration)| match declaration {
            OutputTypeDeclaration::Header(header) => Some(*header),
            OutputTypeDeclaration::Typedef(_) => None,
        })
}

fn table_index(name: &str) -> Option<usize> {
    OUTPUT_TYPE_DECLARATIONS
        .iter()
        .position(|(declared, _)| *declared == name)
}

/// The headers and typedefs one function's output starts with.
#[derive(Debug, Default)]
pub(super) struct TypePrelude {
    /// Header file names, printed sorted.
    headers: BTreeSet<&'static str>,
    /// Indices into [`OUTPUT_TYPE_DECLARATIONS`], printed in table order.
    typedefs: BTreeSet<usize>,
}

impl TypePrelude {
    /// What declaring every [`OUTPUT_TYPE_DECLARATIONS`] name `texts` use
    /// takes, leaving out what would clash with the `ordinary` names (see
    /// [`ordinary_names`]).
    ///
    /// A name in `ordinary` is not a type in this output, so it gets no
    /// declaration, and neither does a header that defines such a name.
    /// `<stdbool.h>` is also left out whenever `true` or `false` appears as a
    /// word at all: its macros would rewrite that name, and the C printer
    /// never prints them as literals. A [`STDIO_TYPE_NAMES`] type gets
    /// `<stdio.h>`, unless an `ordinary` name is spelled the same.
    pub(super) fn for_texts<'a>(
        texts: impl IntoIterator<Item = &'a str>,
        ordinary: &HashSet<String>,
    ) -> Self {
        let named = scan_texts(texts);
        let mut blocked: BTreeSet<&'static str> = headers_defining(ordinary).collect();
        if named.names_a_stdbool_value {
            blocked.insert("stdbool.h");
        }
        let mut prelude = Self::default();
        let types = named
            .used
            .into_iter()
            .filter(|&index| !ordinary.contains(OUTPUT_TYPE_DECLARATIONS[index].0));
        for index in types {
            prelude.declare(index, &blocked);
        }
        if named
            .stdio_types
            .iter()
            .any(|stdio_type| !ordinary.contains(*stdio_type))
        {
            prelude.include("stdio.h");
        }
        prelude
    }

    /// Declare table entry `index`, unless it comes from a `blocked` header.
    fn declare(&mut self, index: usize, blocked: &BTreeSet<&'static str>) {
        match OUTPUT_TYPE_DECLARATIONS[index].1 {
            OutputTypeDeclaration::Header(header) if !blocked.contains(header) => {
                self.headers.insert(header);
            }
            OutputTypeDeclaration::Header(_) => {}
            OutputTypeDeclaration::Typedef(_) => {
                self.typedefs.insert(index);
            }
        }
    }

    /// Include `header` too, for a reason other than a type name.
    pub(super) fn include(&mut self, header: &'static str) {
        self.headers.insert(header);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.headers.is_empty() && self.typedefs.is_empty()
    }

    /// The lines, each ending in a newline: the `#include`s, then the typedefs.
    ///
    /// Headers come first because nothing in them depends on the typedefs, and
    /// the typedefs come before every other declaration, since aggregate
    /// members and `extern` prototypes are written in terms of them.
    pub(super) fn render(&self) -> String {
        let headers = self
            .headers
            .iter()
            .map(|header| output_type_declaration_line("", OutputTypeDeclaration::Header(header)));
        let typedefs = self.typedefs.iter().map(|&index| {
            let (name, declaration) = OUTPUT_TYPE_DECLARATIONS[index];
            output_type_declaration_line(name, declaration)
        });
        headers
            .chain(typedefs)
            .fold(String::new(), |mut out, line| {
                out.push_str(&line);
                out.push('\n');
                out
            })
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::TypePrelude;

    fn prelude(texts: &[&str]) -> String {
        TypePrelude::for_texts(texts.iter().copied(), &HashSet::new()).render()
    }

    fn int(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    fn binding(name: &str, ty: NirType) -> NirBinding {
        NirBinding {
            name: name.into(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }

    /// `value = external(); return value;` with `value` and the result of type `ty`.
    fn caller_of_external(ty: NirType) -> HirFunction {
        HirFunction {
            name: "caller".into(),
            return_type: ty.clone(),
            locals: vec![binding("value", ty.clone())],
            body: vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("value".into()),
                    rhs: HirExpr::Call {
                        origin: None,
                        target: "external".into(),
                        args: vec![],
                        ty,
                    },
                },
                HirStmt::Return(Some(HirExpr::Var("value".into())), Default::default()),
            ],
            ..HirFunction::default()
        }
    }

    fn print(hir: &HirFunction) -> (String, Vec<RecoveredLineMapping>) {
        render_hir_function_with_provenance(
            hir,
            &MlilPreviewOptions::default(),
            None,
            PrintProfile::Hir,
            &HashMap::from([("value".to_string(), 0x1000)]),
        )
    }

    #[test]
    fn a_function_declares_the_types_it_names_before_its_other_declarations() {
        let (code, mappings) = print(&caller_of_external(int(32, false)));
        assert!(
            code.starts_with("typedef unsigned int uint;\nextern uint external("),
            "{code}"
        );
        assert!(code.contains("\nuint caller("), "{code}");
        // The definition's line number moved with the line put before it.
        assert_eq!(mappings.len(), 1, "{mappings:?}");
        let line = code.lines().nth(mappings[0].line_number - 1).unwrap();
        assert!(line.contains("value = external("), "{line:?} in\n{code}");
    }

    #[test]
    fn a_function_with_nothing_else_to_declare_still_declares_its_types() {
        let hir = HirFunction {
            name: "identity".into(),
            return_type: int(16, false),
            params: vec![binding("a", int(16, false))],
            body: vec![HirStmt::Return(
                Some(HirExpr::Var("a".into())),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let (code, _) = print(&hir);
        assert!(
            code.starts_with("typedef unsigned short ushort;\n\nushort identity(ushort a)"),
            "{code}"
        );
    }

    #[test]
    fn a_function_naming_no_such_type_prints_as_before() {
        let (code, _) = print(&caller_of_external(int(32, true)));
        assert!(code.starts_with("extern int external("), "{code}");
        assert!(
            !code.contains("typedef") && !code.contains("#include"),
            "{code}"
        );
    }

    #[test]
    fn each_used_name_is_declared_once_in_a_fixed_order() {
        let body = "uint f(uchar *p, size_t n)\n{\n    uint8_t b = (uint8_t)*p;\n    bool z = n == 0;\n    return (uint)b + (uint)z;\n}\n";
        assert_eq!(
            prelude(&[body]),
            "#include <stdbool.h>\n#include <stddef.h>\n#include <stdint.h>\n\
             typedef unsigned char uchar;\ntypedef unsigned int uint;\n"
        );
    }

    #[test]
    fn names_are_collected_across_declarations_and_body() {
        let declarations = "struct s8 {\n    undefined4 field_0;\n    ushort field_4;\n};\n";
        let body = "undefined8 g(struct s8 *p) { return 0; }\n";
        assert_eq!(
            prelude(&[declarations, body]),
            "typedef unsigned int undefined4;\n\
             typedef unsigned long long undefined8;\n\
             typedef unsigned short ushort;\n"
        );
    }

    #[test]
    fn a_text_using_none_needs_nothing() {
        let body = "int f(unsigned int a, char *s)\n{\n    return a + s[0];\n}\n";
        assert!(TypePrelude::for_texts([body], &HashSet::new()).is_empty());
        assert_eq!(prelude(&[body]), "");
    }

    #[test]
    fn words_in_comments_strings_and_longer_names_are_not_uses() {
        let body = "int f(void)\n{\n    /* uint */ int uint_count = 0; // bool\n    puts(\"size_t uchar\");\n    return my_uint + uint32;\n}\n";
        assert!(
            TypePrelude::for_texts([body], &HashSet::new()).is_empty(),
            "{}",
            prelude(&[body])
        );
    }

    #[test]
    fn an_extra_header_sorts_with_the_others() {
        let mut prelude = TypePrelude::for_texts(["bool f(FILE *fp);"], &HashSet::new());
        prelude.include("stdio.h");
        assert_eq!(
            prelude.render(),
            "#include <stdbool.h>\n#include <stdio.h>\n"
        );
    }

    #[test]
    fn a_text_naming_a_stdio_type_includes_stdio() {
        assert_eq!(
            prelude(&["extern int fgetpos(FILE * stream, fpos_t * pos);"]),
            "#include <stdio.h>\n"
        );
        let ordinary = HashSet::from(["fpos_t".to_string()]);
        assert!(TypePrelude::for_texts(["long fpos_t;"], &ordinary).is_empty());
    }

    #[test]
    fn a_name_declared_as_a_function_or_object_gets_no_type_declaration() {
        let ordinary = HashSet::from(["uint".to_string(), "size_t".to_string()]);
        let text = "int uint(void)\n{\n    int size_t = (uchar)(ptrdiff_t)0;\n    return (uint8_t)size_t;\n}\n";
        // `uchar` and `uint8_t` are still types here. `uint` is the function,
        // and `<stddef.h>`, which would define the local `size_t`, stays out
        // with `ptrdiff_t` and every other name it brings.
        assert_eq!(
            TypePrelude::for_texts([text], &ordinary).render(),
            "#include <stdint.h>\ntypedef unsigned char uchar;\n"
        );
    }

    #[test]
    fn stdbool_stays_out_when_its_words_are_names() {
        let flagged = "bool f(int true)\n{\n    return true;\n}\n";
        assert!(TypePrelude::for_texts([flagged], &HashSet::new()).is_empty());
        let local = HashSet::from(["bool".to_string()]);
        assert!(
            TypePrelude::for_texts(["int f(void) { int bool = 0; return bool; }"], &local)
                .is_empty()
        );
    }

    #[test]
    fn a_function_named_like_a_type_is_printed_without_that_type() {
        let mut hir = caller_of_external(int(32, true));
        hir.name = "uint".into();
        let (code, _) = print(&hir);
        assert!(!code.contains("typedef unsigned int uint;"), "{code}");
        assert!(code.contains("int uint("), "{code}");
    }

    #[test]
    fn a_local_named_true_keeps_stdbool_out() {
        let hir = HirFunction {
            name: "check".into(),
            return_type: NirType::Bool,
            params: vec![binding("flag", NirType::Bool)],
            locals: vec![binding("true", int(32, true))],
            body: vec![HirStmt::Return(
                Some(HirExpr::Var("flag".into())),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let (code, _) = print(&hir);
        assert!(!code.contains("#include <stdbool.h>"), "{code}");
    }
}

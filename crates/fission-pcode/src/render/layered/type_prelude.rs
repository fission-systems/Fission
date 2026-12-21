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
//! and only the printed text sees all of them.

use super::super::c_text::visit_c_identifiers;
use super::super::printer::{
    OUTPUT_TYPE_DECLARATIONS, OutputTypeDeclaration, output_type_declaration_line,
};
use std::collections::BTreeSet;

/// The headers and typedefs one function's output starts with.
#[derive(Debug, Default)]
pub(super) struct TypePrelude {
    /// Header file names, printed sorted.
    headers: BTreeSet<&'static str>,
    /// Indices into [`OUTPUT_TYPE_DECLARATIONS`], printed in table order.
    typedefs: BTreeSet<usize>,
}

impl TypePrelude {
    /// What declaring every [`OUTPUT_TYPE_DECLARATIONS`] name `texts` use takes.
    pub(super) fn for_texts<'a>(texts: impl IntoIterator<Item = &'a str>) -> Self {
        let mut prelude = Self::default();
        for text in texts {
            visit_c_identifiers(text, |_, _, name| prelude.declare(name));
        }
        prelude
    }

    fn declare(&mut self, name: &str) {
        let Some(index) = OUTPUT_TYPE_DECLARATIONS
            .iter()
            .position(|(declared, _)| *declared == name)
        else {
            return;
        };
        match OUTPUT_TYPE_DECLARATIONS[index].1 {
            OutputTypeDeclaration::Header(header) => {
                self.headers.insert(header);
            }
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
        TypePrelude::for_texts(texts.iter().copied()).render()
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
        assert!(TypePrelude::for_texts([body]).is_empty());
        assert_eq!(prelude(&[body]), "");
    }

    #[test]
    fn words_in_comments_strings_and_longer_names_are_not_uses() {
        let body = "int f(void)\n{\n    /* uint */ int uint_count = 0; // bool\n    puts(\"size_t uchar\");\n    return my_uint + uint32;\n}\n";
        assert!(
            TypePrelude::for_texts([body]).is_empty(),
            "{}",
            prelude(&[body])
        );
    }

    #[test]
    fn an_extra_header_sorts_with_the_others() {
        let mut prelude = TypePrelude::for_texts(["bool f(FILE *fp);"]);
        prelude.include("stdio.h");
        assert_eq!(
            prelude.render(),
            "#include <stdbool.h>\n#include <stdio.h>\n"
        );
    }
}

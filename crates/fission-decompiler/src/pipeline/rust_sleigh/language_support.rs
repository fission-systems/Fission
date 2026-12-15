//! Languages whose lift is real but whose decompilation is not modelled.
//!
//! The lifter runs any language it has a `.sla` for, and the loader maps JVM
//! class files and DEX files onto `JVM:BE:32:default` and `Dalvik:LE:32:*`.
//! The decompiler's value model, though, is that of a machine with
//! ABI-defined registers and a stack frame: arguments arrive in registers or
//! at stack slots the calling convention names, and a return value leaves in
//! one. A bytecode VM has neither. Its operands live in an operand stack or
//! in numbered virtual registers of the *frame*, its calls name constant-pool
//! entries (`cpool`, which Fission has no resolver for), and the compiler
//! spec describes no storage the return value could be read from.
//!
//! Left to run, the pipeline prints something that reads as C and means
//! nothing. On the fixtures `Hello.add(int a, int b) { return a + b; }`
//! (`javap -c`: `iload_0; iload_1; iadd; ireturn`; `dexdump -d`: `add-int;
//! return`):
//!
//! - JVM: `*slot_neg_4 = *(uint *)(0); ...; return return_address;`, which
//!   returns a variable nothing assigned;
//! - Dalvik: `return sp;`.
//!
//! A wrong answer printed as an answer is worse than no answer, so these are
//! refused by name before any stage runs, with the same typed outcome as an
//! architecture the midend does not support: the CLI attaches the assembly
//! listing under the reason. The lifter, `disasm` and the emulator are not
//! affected.
//!
//! The list is evidence, not a guess: a language is added here when a
//! function with a known source was decompiled to text that disagrees with
//! it. Lifting such a language to a decompilable form is what removes it.

use fission_loader::loader::LoadedBinary;

/// A processor (the first field of a SLEIGH language id) and why its
/// decompilation is refused.
const NOT_DECOMPILED: &[(&str, &str)] = &[
    (
        "JVM",
        "JVM bytecode keeps its operands on an operand stack and names calls and fields through \
         the constant pool, which has no resolver; the value model has no ABI slot for them",
    ),
    (
        "Dalvik",
        "Dalvik bytecode keeps its operands in numbered virtual registers of a frame and names \
         calls and fields through the constant pool, which has no resolver; the value model has \
         no ABI slot for them",
    ),
];

/// Why `language_id` (`processor:endian:size:variant`) is not decompiled, or
/// `None` if the pipeline may run.
pub(crate) fn unsupported_language_reason(language_id: &str) -> Option<&'static str> {
    let processor = language_id.split(':').next()?;
    NOT_DECOMPILED
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(processor))
        .map(|(_, reason)| *reason)
}

/// The refusal for `binary`, formatted as the pipeline's typed
/// `nir_unsupported` failure, or `None` if its language is decompiled.
///
/// The text keeps the phrase `unsupported architecture`, which both the
/// failure taxonomy (`nir_architecture_unsupported`) and the CLI's assembly
/// fallback key on.
pub(crate) fn refusal_for(binary: &LoadedBinary) -> Option<String> {
    let language_id = binary.sleigh_language_id()?;
    let reason = unsupported_language_reason(language_id)?;
    Some(format!(
        "nir_unsupported: unsupported architecture for decompilation ({language_id}): {reason}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytecode_vm_languages_are_refused_and_machine_languages_are_not() {
        for id in [
            "JVM:BE:32:default",
            "Dalvik:LE:32:DEX_Base",
            "Dalvik:LE:32:DEX_Android13",
            "dalvik:LE:32:default",
        ] {
            assert!(unsupported_language_reason(id).is_some(), "{id}");
        }
        for id in [
            "x86:LE:64:default",
            "x86:LE:16:Real Mode",
            "AARCH64:LE:64:v8A",
            "ARM:LE:32:v8",
            "MIPS:BE:32:default",
            "JVMX:LE:32:default",
            "",
        ] {
            assert!(unsupported_language_reason(id).is_none(), "{id}");
        }
    }

    fn fixture(relative: &str) -> LoadedBinary {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-loader/tests/fixtures")
            .join(relative);
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        LoadedBinary::from_bytes(bytes, relative.into())
            .unwrap_or_else(|e| panic!("{relative}: {e}"))
    }

    /// The real programs, through the public entry: `Hello.add` is
    /// `a + b` in the source (`Hello.java`), and the pipeline used to print a
    /// function that returns an unassigned variable instead.
    #[test]
    fn decompiling_a_class_or_dex_function_is_refused_with_the_typed_outcome() {
        let config = crate::RustSleighDecompileConfig::cli_defaults();
        for (path, language) in [
            ("java/Hello.class", "JVM:BE:32:default"),
            ("dex/hello_038.dex", "Dalvik:LE:32:DEX_Oreo"),
        ] {
            let binary = fixture(path);
            assert_eq!(binary.sleigh_language_id(), Some(language), "{path}");
            let add = binary
                .functions
                .iter()
                .find(|f| f.name == "Hello.add")
                .unwrap_or_else(|| panic!("{path}: Hello.add"));
            let error = crate::decompile_with_rust_sleigh(
                &binary,
                add.address,
                &add.name,
                &config,
                None,
                None,
            )
            .expect_err(path);
            assert!(error.starts_with("nir_unsupported:"), "{path}: {error}");
            assert!(error.contains(language), "{path}: {error}");
            assert_eq!(
                crate::classify_nir_failure_refined(&error),
                "nir_architecture_unsupported",
                "{path}"
            );
        }
    }

    /// The gate is the language's, not the pipeline's: an x86-64 program from
    /// the same entry still decompiles.
    #[test]
    fn a_machine_language_program_is_not_refused() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-loader/testdata/x64_dyn_puts.elf");
        let binary = LoadedBinary::from_bytes(std::fs::read(&path).unwrap(), "x64".into()).unwrap();
        assert!(refusal_for(&binary).is_none());
    }
}

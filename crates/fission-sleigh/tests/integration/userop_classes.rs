//! The user operations that are not calls, checked against the compiled
//! userop tables and constructor templates of the families that list them.

use fission_core::architecture::BinaryLoadSpec;
use fission_pcode_ir::UseropClass;
use fission_sleigh::compiler::{
    CompiledConstTpl, CompiledOpTpl, CompiledOpTplOpcode, CompiledVarnodeTpl,
};
use fission_sleigh::runtime::{
    all_constructors, classed_userop_names, userop_class_of, userop_classes,
    userop_map_for_load_spec, RuntimeSleighFrontend,
};
use std::collections::{BTreeSet, HashMap};

const FAMILIES: [(&str, &[&str]); 2] = [
    (
        "x86",
        &[
            "x86:LE:64:default",
            "x86:LE:32:default",
            "x86:LE:16:Real Mode",
        ],
    ),
    (
        "AARCH64",
        &["AARCH64:LE:64:v8A", "AARCH64:LE:64:AppleSilicon"],
    ),
];

fn userops(language_id: &str) -> HashMap<u32, String> {
    let spec = BinaryLoadSpec::new("ELF", 0, language_id, "gcc", "unit-test");
    userop_map_for_load_spec(&spec)
        .unwrap_or_else(|| panic!("no userop table for {language_id}"))
        .into_iter()
        .collect()
}

#[test]
fn every_classed_name_is_declared_by_its_family() {
    for (family, languages) in FAMILIES {
        let declared: BTreeSet<String> = languages
            .iter()
            .flat_map(|&id| userops(id).into_values())
            .collect();
        let classed: Vec<_> = classed_userop_names(family).collect();
        assert!(!classed.is_empty(), "{family} lists nothing");
        let unknown: Vec<_> = classed
            .iter()
            .filter(|(name, _)| !declared.contains(*name))
            .collect();
        assert!(unknown.is_empty(), "{family}: not declared: {unknown:?}");
    }
}

#[test]
fn each_list_is_sorted_and_no_name_has_two_classes() {
    for (family, _) in FAMILIES {
        let mut seen = BTreeSet::new();
        for class in [UseropClass::Value, UseropClass::Ordered] {
            let names: Vec<&str> = classed_userop_names(family)
                .filter(|&(_, c)| c == class)
                .map(|(name, _)| name)
                .collect();
            assert!(
                names.windows(2).all(|pair| pair[0] < pair[1]),
                "{family} {class:?} is not sorted"
            );
            for name in names {
                assert!(seen.insert(name), "{family}: {name} has two classes");
                assert_eq!(userop_class_of(family, name), Some(class), "{name}");
            }
        }
    }
}

/// An operation that only computes a value must write it: a use without an
/// output would be a use for its effect.
#[test]
fn every_use_of_a_value_name_has_an_output() {
    for (family, languages) in FAMILIES {
        for &language in languages {
            check_language_outputs(family, language);
        }
    }
}

fn userop_index(op: &CompiledOpTpl, language: &str, key: impl std::fmt::Debug) -> u64 {
    let Some(CompiledVarnodeTpl::Varnode { offset, .. }) = op.inputs.first() else {
        panic!("{language} {key:?}: a CALLOTHER without an index");
    };
    let CompiledConstTpl::Real { value } = **offset else {
        panic!("{language} {key:?}: a computed CALLOTHER index");
    };
    value
}

fn check_language_outputs(family: &str, language: &str) {
    let frontend = RuntimeSleighFrontend::new_for_language(language).expect(language);
    let compiled = frontend.compiled_frontend().expect("a compiled frontend");
    let names: HashMap<u64, &str> = compiled
        .userops
        .iter()
        .map(|(&index, name)| (u64::from(index), name.as_str()))
        .collect();
    let mut checked = 0;
    for (key, constructor) in all_constructors(compiled) {
        let named = constructor.named_templates.iter().flatten();
        for op in named
            .flat_map(|template| &template.ops)
            .chain(&constructor.constructor_template.ops)
        {
            if op.opcode != CompiledOpTplOpcode::CallOther {
                continue;
            }
            let value = userop_index(op, language, &key);
            let name = names[&value];
            if userop_class_of(family, name) == Some(UseropClass::Value) {
                checked += 1;
                assert!(
                    op.output.is_some(),
                    "{language} {key:?}: {name} has no output"
                );
            }
        }
    }
    assert!(checked > 0, "{language}: no value use was checked");
}

/// Names that transfer control, write registers or flags their p-code does
/// not declare, or read registers it does not pass, stay calls.
#[test]
fn operations_that_act_like_calls_are_not_classed() {
    for (language, names) in [
        (
            "x86:LE:64:default",
            &[
                "rdtscp",
                "cpuid",
                "cpuid_basic_info",
                "syscall",
                "sysenter",
                "swi",
                "vmcall",
                "xbegin",
                "monitor",
                "mwait",
                "wrmsr",
                "segment",
                "x87CheckPending",
                "xsave",
                "vmovdqa32_avx512f",
                // `VSTMXCSR` stores MXCSR, which its use does not pass.
                "vstmxcsr_avx",
            ][..],
        ),
        (
            "AARCH64:LE:64:v8A",
            &[
                "CallSupervisor",
                "CallHyperVisor",
                "CallSecureMonitor",
                "SoftwareBreakpoint",
                "HaltBreakPoint",
                "UndefinedInstructionException",
                "ExceptionReturn",
                "UnkSytemRegRead",
                "SVE_ptest",
                "SVE_ctermeq",
                "SVE_wrffr",
                "NEON_uqsub",
                "NEON_sdot",
                "NEON_ext",
                "AT_S1E1R",
                "memorySet",
            ][..],
        ),
    ] {
        let table = userops(language);
        let classes = userop_classes(language, &table);
        let family = language.split(':').next().expect("a family");
        for name in names {
            let (&index, _) = table
                .iter()
                .find(|(_, declared)| declared.as_str() == *name)
                .unwrap_or_else(|| panic!("{language} does not declare {name}"));
            assert_eq!(classes.get(&index), None, "{name}");
            assert_eq!(userop_class_of(family, name), None, "{name}");
        }
    }
}

/// `LDS` to FPSCR is not a call to a callee's analyses. Its use has no output,
/// so a `.cspec` no-op may drop it.
#[test]
fn the_superh_bank_exchange_is_not_a_call() {
    let language = "SuperH4:LE:32:default";
    let table = userops(language);
    let (index, _) = table
        .iter()
        .find(|(_, name)| *name == "exchangeFPRbanks")
        .expect("the spec declares the exchange");
    assert_eq!(
        userop_classes(language, &table),
        HashMap::from([(*index, UseropClass::Ordered)])
    );
    let frontend = RuntimeSleighFrontend::new_for_language(language).expect(language);
    let compiled = frontend.compiled_frontend().expect("a compiled frontend");
    let uses: Vec<_> = all_constructors(compiled)
        .into_iter()
        .flat_map(|(_, constructor)| constructor.constructor_template.ops.clone())
        .filter(|op| op.opcode == CompiledOpTplOpcode::CallOther)
        .filter(|op| userop_index(op, language, "") == u64::from(*index))
        .collect();
    assert_eq!(uses.len(), 2, "LDS and LDS.L to FPSCR");
    assert!(uses.iter().all(|op| op.output.is_none()));
}

/// The divisor check after a MIPS division (`teq $5, $0, 7`) keeps the registers; the
/// instructions that enter the kernel for a service do not.
#[test]
fn only_the_conditional_trap_of_mips_is_not_a_call() {
    for language in ["MIPS:BE:32:default", "MIPS:LE:64:default", "MIPS:BE:32:R6"] {
        let table = userops(language);
        let classes = userop_classes(language, &table);
        let classed: Vec<_> = classes
            .iter()
            .map(|(index, class)| (table[index].as_str(), *class))
            .collect();
        assert_eq!(classed, [("trap", UseropClass::Ordered)], "{language}");
        for name in ["break", "syscall"] {
            assert!(table.values().any(|declared| declared == name), "{name}");
        }
    }
}

/// A list applies to its own family only: other specs declare the same names
/// for other semantics.
#[test]
fn a_name_is_classed_only_in_its_own_family() {
    assert_eq!(userop_class_of("x86", "crc32"), Some(UseropClass::Value));
    assert_eq!(userop_class_of("x86", "LOCK"), Some(UseropClass::Ordered));
    assert_eq!(
        userop_class_of("AARCH64", "DataMemoryBarrier"),
        Some(UseropClass::Ordered)
    );
    for family in ["ARM", "AARCH64", "tricore", "MIPS"] {
        assert_eq!(userop_class_of(family, "crc32"), None, "{family}");
        assert_eq!(userop_class_of(family, "LOCK"), None, "{family}");
    }
    assert_eq!(userop_class_of("x86", "DataMemoryBarrier"), None);
    assert_eq!(userop_class_of("ARM", "DataMemoryBarrier"), None);

    let table = HashMap::from([(1, "crc32".to_string()), (2, "mystery_op".to_string())]);
    assert_eq!(
        userop_classes("x86:LE:32:default", &table),
        HashMap::from([(1, UseropClass::Value)])
    );
    assert!(userop_classes("ARM:LE:32:v8", &table).is_empty());
}

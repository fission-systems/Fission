//! Rule and routine data for the SAST engine.
//!
//! The analysis never branches on a function name. It looks names up in the
//! tables here, the same way `call_leads` does, and each table entry states
//! the routine's contract (which slot is a command, which is a format string,
//! how many bytes the copy may write). Adding a language routine is data.

use serde::Serialize;

use crate::analysis::call_leads::{
    PropagatorSpec, SinkSpec, SourceSpec, SourceTaint, default_sinks, default_sources, merge_sinks,
    merge_sources, propagator_specs,
};

/// One check shipped by the SAST engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CheckSpec {
    pub id: &'static str,
    pub cwe: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// SARIF `reportingConfiguration.level` under the default profile.
    pub level: &'static str,
}

pub const CHECKS: &[CheckSpec] = &[
    CheckSpec {
        id: "command-from-input",
        cwe: "CWE-78",
        title: "Command argument reaches from an input source",
        description: "A command slot of system, popen or an exec routine has an origin that reaches an input source.",
        level: "warning",
    },
    CheckSpec {
        id: "command-not-literal",
        cwe: "CWE-78",
        title: "Command argument is not a string literal",
        description: "A command slot of system, popen or an exec routine has an origin other than a string literal (no input source required).",
        level: "note",
    },
    CheckSpec {
        id: "format-not-literal",
        cwe: "CWE-134",
        title: "Format string is not a literal",
        description: "The format slot of a printf-style routine is not a string literal.",
        level: "warning",
    },
    CheckSpec {
        id: "stack-copy-unbounded",
        cwe: "CWE-121",
        title: "Unbounded copy into a stack buffer",
        description: "A length-unbounded routine writes into a local stack buffer from a source or a non-literal value.",
        level: "warning",
    },
    CheckSpec {
        id: "stack-copy-length",
        cwe: "CWE-121",
        title: "Copy length exceeds a stack buffer",
        description: "A length argument of a buffer-copy routine is a constant larger than the local buffer, or originates at an input source.",
        level: "warning",
    },
    CheckSpec {
        id: "dangerous-routine",
        cwe: "CWE-242",
        title: "Use of an inherently dangerous routine",
        description: "A call to gets, which cannot bound the bytes it writes.",
        level: "note",
    },
];

pub fn check_spec(id: &str) -> Option<&'static CheckSpec> {
    CHECKS.iter().find(|check| check.id == id)
}

/// Which slot of a routine is the command string.
const COMMAND_SLOTS: &[(&str, usize)] = &[
    ("system", 0),
    ("popen", 0),
    ("execl", 0),
    ("execlp", 0),
    ("execle", 0),
    ("execv", 0),
    ("execvp", 0),
    ("execve", 0),
];

/// A routine with no length bound: `(name, destination slot, source slot)`.
/// `gets` writes stdin into slot 0 and takes no source argument.
const UNBOUNDED_COPIES: &[(&str, usize, Option<usize>)] = &[
    ("strcpy", 0, Some(1)),
    ("strcat", 0, Some(1)),
    ("sprintf", 0, Some(1)),
    ("vsprintf", 0, Some(1)),
    ("gets", 0, None),
];

/// A routine whose length argument bounds the copy:
/// `(name, destination slot, source slot, length slot)`.
const BOUNDED_COPIES: &[(&str, usize, usize, usize)] = &[
    ("strncpy", 0, 1, 2),
    ("memcpy", 0, 1, 2),
    ("snprintf", 0, 2, 1),
    ("__memcpy_chk", 0, 1, 2),
    ("__snprintf_chk", 0, 4, 1),
];

/// `printf`-style routines: `(name, format slot)`.
const FORMAT_SLOTS: &[(&str, usize)] = &[
    ("printf", 0),
    ("fprintf", 1),
    ("vprintf", 0),
    ("vfprintf", 1),
    ("syslog", 1),
    ("dprintf", 1),
    ("sprintf", 1),
    ("vsprintf", 1),
    ("snprintf", 2),
    ("__sprintf_chk", 3),
    ("__snprintf_chk", 4),
    ("__printf_chk", 1),
    ("__fprintf_chk", 2),
    ("__vprintf_chk", 1),
    ("__vfprintf_chk", 2),
    ("__syslog_chk", 2),
    ("__dprintf_chk", 2),
];

const DANGEROUS_ROUTINES: &[&str] = &["gets"];

/// Extra input sources used by source frontends in languages whose standard
/// library has no libc names. They are additive to the `leads` defaults.
const EXTRA_SOURCE_TABLE: &[(&str, SourceTaint)] = &[
    ("input", SourceTaint::Return),
    ("getline", SourceTaint::OutSlot(0)),
    ("read_line", SourceTaint::OutSlot(0)),
    ("read_to_string", SourceTaint::OutSlot(0)),
    ("std::env::var", SourceTaint::Return),
    ("std::fs::read", SourceTaint::Return),
    ("std::fs::read_to_string", SourceTaint::Return),
];

/// Extra propagators not present in the `leads` table.
const EXTRA_PROPAGATORS: &[PropagatorSpec] = &[PropagatorSpec {
    name: "vsprintf",
    dest_slot: 0,
    data_slots: &[],
    format_slot: Some(1),
}];

pub fn command_slot(name: &str) -> Option<usize> {
    COMMAND_SLOTS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, slot)| *slot)
}

pub fn unbounded_copy(name: &str) -> Option<(usize, Option<usize>)> {
    UNBOUNDED_COPIES
        .iter()
        .find(|(known, _, _)| *known == name)
        .map(|(_, dest, source)| (*dest, *source))
}

pub fn bounded_copy(name: &str) -> Option<(usize, usize, usize)> {
    BOUNDED_COPIES
        .iter()
        .find(|(known, _, _, _)| *known == name)
        .map(|(_, dest, source, length)| (*dest, *source, *length))
}

pub fn format_slot(name: &str) -> Option<usize> {
    FORMAT_SLOTS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, slot)| *slot)
}

pub fn is_dangerous_routine(name: &str) -> bool {
    DANGEROUS_ROUTINES.contains(&name)
}

const APPEND_PROPAGATORS: &[&str] = &["strcat", "strncat", "__strcat_chk"];

pub fn is_append_propagator(name: &str) -> bool {
    APPEND_PROPAGATORS.contains(&name)
}

/// Every slots a routine's call site reports: the slots from the `leads`
/// table plus the special slots the checks read.
pub fn sink_slots(name: &str, base: &SinkSpec) -> Vec<usize> {
    let mut slots = base.slots.clone();
    if let Some(slot) = command_slot(name) {
        slots.push(slot);
    }
    if let Some((dest, source)) = unbounded_copy(name) {
        slots.push(dest);
        if let Some(source) = source {
            slots.push(source);
        }
    }
    if let Some((dest, source, length)) = bounded_copy(name) {
        slots.extend([dest, source, length]);
    }
    if let Some(slot) = format_slot(name) {
        slots.push(slot);
    }
    slots.sort_unstable();
    slots.dedup();
    slots
}

/// Format-only sinks added to the catalog for SAST checks. They are not in
/// the `leads` default sink list: `leads` reports calls that copy data into
/// a buffer or run something, while these only tell us a format string is
/// being consumed.
const FORMAT_ONLY_SINKS: &[(&str, &[usize], Option<usize>)] = &[
    ("printf", &[0], Some(0)),
    ("fprintf", &[1], Some(1)),
    ("vprintf", &[0], Some(0)),
    ("vfprintf", &[1], Some(1)),
    ("syslog", &[1], Some(1)),
    ("dprintf", &[1], Some(1)),
    ("__printf_chk", &[1], Some(1)),
    ("__fprintf_chk", &[2], Some(2)),
    ("__vprintf_chk", &[1], Some(1)),
    ("__vfprintf_chk", &[2], Some(2)),
    ("__syslog_chk", &[2], Some(2)),
    ("__dprintf_chk", &[2], Some(2)),
];

/// Default check sinks: the `leads` sinks plus format-only sinks, with the
/// check-relevant slots added.
pub fn default_check_sinks() -> Vec<SinkSpec> {
    let mut sinks = default_sinks();
    for &(name, slots, format) in FORMAT_ONLY_SINKS {
        if !sinks.iter().any(|sink| sink.name == name) {
            sinks.push(SinkSpec {
                name: name.to_string(),
                slots: slots.to_vec(),
                format_slot: format,
            });
        }
    }
    for &name in DANGEROUS_ROUTINES {
        if !sinks.iter().any(|sink| sink.name == name) {
            sinks.push(SinkSpec {
                name: name.to_string(),
                slots: vec![0],
                format_slot: None,
            });
        }
    }
    for sink in &mut sinks {
        sink.slots = sink_slots(&sink.name, sink);
        if sink.format_slot.is_none() {
            sink.format_slot = format_slot(&sink.name);
        }
    }
    sinks.sort_by(|a, b| a.name.cmp(&b.name));
    sinks
}

pub fn merge_check_sinks(include_defaults: bool, extra: Vec<SinkSpec>) -> Vec<SinkSpec> {
    let base = if include_defaults {
        default_check_sinks()
    } else {
        Vec::new()
    };
    let mut sinks = merge_sinks(false, base);
    for spec in extra {
        match sinks.iter_mut().find(|known| known.name == spec.name) {
            Some(known) => {
                known.slots.extend(spec.slots.iter().copied());
                known.slots.sort_unstable();
                known.slots.dedup();
                if known.format_slot.is_none() {
                    known.format_slot = spec.format_slot;
                }
            }
            None => sinks.push(spec),
        }
    }
    for sink in &mut sinks {
        let all = sink_slots(&sink.name, sink);
        sink.slots.extend(all);
        sink.slots.sort_unstable();
        sink.slots.dedup();
        if sink.format_slot.is_none() {
            sink.format_slot = format_slot(&sink.name);
        }
    }
    sinks.sort_by(|a, b| a.name.cmp(&b.name));
    sinks
}

pub fn default_check_sources() -> Vec<SourceSpec> {
    let extra = EXTRA_SOURCE_TABLE
        .iter()
        .map(|(name, taint)| SourceSpec {
            name: (*name).to_string(),
            taint: *taint,
        })
        .collect();
    merge_sources(true, extra)
}

pub fn merge_check_sources(include_defaults: bool, extra: Vec<SourceSpec>) -> Vec<SourceSpec> {
    let mut sources = if include_defaults {
        default_check_sources()
    } else {
        Vec::new()
    };
    for spec in extra {
        match sources.iter_mut().find(|known| known.name == spec.name) {
            Some(known) => *known = spec,
            None => sources.push(spec),
        }
    }
    sources
}

/// Look up a propagator by canonical routine name, including the extra
/// table above.
pub fn propagator(name: &str) -> Option<&'static PropagatorSpec> {
    propagator_specs()
        .iter()
        .find(|spec| spec.name == name)
        .or_else(|| EXTRA_PROPAGATORS.iter().find(|spec| spec.name == name))
}

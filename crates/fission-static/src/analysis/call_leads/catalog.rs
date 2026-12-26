//! Source / sink / propagator tables for the `leads` query.
//!
//! These are *query data* describing documented libc contracts (which slot is
//! the command, which buffer receives input), not decompiler shortcuts: the
//! analysis never branches on a function name, it looks names up here.

use std::str::FromStr;

use super::model::SourceTaint;

/// A dangerous call whose argument slots are reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkSpec {
    pub name: String,
    /// Argument slots whose provenance is reported and followed.
    pub slots: Vec<usize>,
    /// Slot holding a `printf` format; its literal decides which variadic
    /// slots after it are also followed.
    pub format_slot: Option<usize>,
}

/// An input source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSpec {
    pub name: String,
    pub taint: SourceTaint,
}

/// A routine that writes data from some argument slots into a destination
/// buffer. Followed when a local buffer reaching a sink was filled by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropagatorSpec {
    pub name: &'static str,
    pub dest_slot: usize,
    pub data_slots: &'static [usize],
    pub format_slot: Option<usize>,
}

const fn sink(
    name: &'static str,
    slots: &'static [usize],
    format_slot: Option<usize>,
) -> (&'static str, &'static [usize], Option<usize>) {
    (name, slots, format_slot)
}

const DEFAULT_SINKS: &[(&str, &[usize], Option<usize>)] = &[
    sink("system", &[0], None),
    sink("popen", &[0], None),
    sink("execl", &[0, 1], None),
    sink("execlp", &[0, 1], None),
    sink("execle", &[0, 1], None),
    sink("execv", &[0, 1], None),
    sink("execvp", &[0, 1], None),
    sink("execve", &[0, 1], None),
    sink("strcpy", &[0, 1], None),
    sink("strcat", &[0, 1], None),
    sink("strncpy", &[0, 1, 2], None),
    sink("memcpy", &[0, 1, 2], None),
    sink("sprintf", &[0, 1], Some(1)),
    sink("vsprintf", &[0, 1], None),
    sink("snprintf", &[0, 1, 2], Some(2)),
    sink("__strcpy_chk", &[0, 1], None),
    sink("__strcat_chk", &[0, 1], None),
    sink("__memcpy_chk", &[0, 1, 2], None),
    sink("__sprintf_chk", &[0, 3], Some(3)),
    sink("__snprintf_chk", &[0, 1, 4], Some(4)),
];

const DEFAULT_SOURCES: &[(&str, SourceTaint)] = &[
    ("recv", SourceTaint::OutSlot(1)),
    ("recvfrom", SourceTaint::OutSlot(1)),
    ("recvmsg", SourceTaint::OutSlot(1)),
    ("read", SourceTaint::OutSlot(1)),
    ("fread", SourceTaint::OutSlot(0)),
    ("fgets", SourceTaint::OutSlot(0)),
    ("gets", SourceTaint::OutSlot(0)),
    ("getenv", SourceTaint::Return),
];

const PROPAGATORS: &[PropagatorSpec] = &[
    PropagatorSpec {
        name: "sprintf",
        dest_slot: 0,
        data_slots: &[],
        format_slot: Some(1),
    },
    PropagatorSpec {
        name: "snprintf",
        dest_slot: 0,
        data_slots: &[],
        format_slot: Some(2),
    },
    PropagatorSpec {
        name: "__sprintf_chk",
        dest_slot: 0,
        data_slots: &[],
        format_slot: Some(3),
    },
    PropagatorSpec {
        name: "__snprintf_chk",
        dest_slot: 0,
        data_slots: &[],
        format_slot: Some(4),
    },
    PropagatorSpec {
        name: "strcpy",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
    PropagatorSpec {
        name: "strncpy",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
    PropagatorSpec {
        name: "strcat",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
    PropagatorSpec {
        name: "strncat",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
    PropagatorSpec {
        name: "memcpy",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
    PropagatorSpec {
        name: "memmove",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
    PropagatorSpec {
        name: "__strcpy_chk",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
    PropagatorSpec {
        name: "__strcat_chk",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
    PropagatorSpec {
        name: "__memcpy_chk",
        dest_slot: 0,
        data_slots: &[1],
        format_slot: None,
    },
];

pub fn propagator(name: &str) -> Option<&'static PropagatorSpec> {
    PROPAGATORS.iter().find(|spec| spec.name == name)
}

pub fn propagator_specs() -> &'static [PropagatorSpec] {
    PROPAGATORS
}

pub fn default_sinks() -> Vec<SinkSpec> {
    DEFAULT_SINKS
        .iter()
        .map(|(name, slots, format_slot)| SinkSpec {
            name: (*name).to_string(),
            slots: slots.to_vec(),
            format_slot: *format_slot,
        })
        .collect()
}

/// Defaults (unless disabled) with `extra` added; an extra entry replaces a
/// default of the same name.
pub fn merge_sinks(include_defaults: bool, extra: Vec<SinkSpec>) -> Vec<SinkSpec> {
    let mut sinks = if include_defaults {
        default_sinks()
    } else {
        Vec::new()
    };
    for spec in extra {
        match sinks.iter_mut().find(|known| known.name == spec.name) {
            Some(known) => {
                known.slots = spec.slots;
            }
            None => sinks.push(spec),
        }
    }
    sinks
}

/// Defaults (unless disabled) with `extra` added; an extra entry replaces a
/// default of the same name.
pub fn merge_sources(include_defaults: bool, extra: Vec<SourceSpec>) -> Vec<SourceSpec> {
    let mut sources = if include_defaults {
        default_sources()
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

pub fn default_sources() -> Vec<SourceSpec> {
    DEFAULT_SOURCES
        .iter()
        .map(|(name, taint)| SourceSpec {
            name: (*name).to_string(),
            taint: *taint,
        })
        .collect()
}

/// Canonical import name: drops a symbol version (`@GLIBC_2.2.5`, `@@…`),
/// an `__imp_` thunk prefix and C-mangling underscores the object format
/// added (`_system` on Mach-O). Fortified `__*_chk` names keep their prefix.
pub fn canonical_import_name(name: &str) -> &str {
    let name = name.trim();
    let name = name.split('@').next().unwrap_or(name);
    let name = name.rsplit('!').next().unwrap_or(name);
    let name = name.strip_prefix("__imp_").unwrap_or(name);
    if name.starts_with("__") {
        return name;
    }
    name.trim_start_matches('_')
}

fn parse_slots(text: &str) -> Result<Vec<usize>, String> {
    let mut slots = text
        .split(',')
        .map(|part| {
            part.trim()
                .parse::<usize>()
                .map_err(|_| format!("`{part}` is not an argument slot number"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    slots.sort_unstable();
    slots.dedup();
    if slots.is_empty() {
        return Err("no argument slots given".to_string());
    }
    Ok(slots)
}

/// `NAME` or `NAME:SLOT[,SLOT…]`. A bare name reports slot 0.
impl FromStr for SinkSpec {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (name, slots) = match text.split_once(':') {
            Some((name, slots)) => (name, parse_slots(slots)?),
            None => (text, vec![0]),
        };
        let name = name.trim();
        if name.is_empty() {
            return Err("sink name is empty".to_string());
        }
        Ok(Self {
            name: name.to_string(),
            slots,
            format_slot: None,
        })
    }
}

/// `NAME` / `NAME:ret` (the return value) or `NAME:outN` (the buffer in slot N).
impl FromStr for SourceSpec {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (name, taint) = match text.split_once(':') {
            None => (text, SourceTaint::Return),
            Some((name, "ret")) => (name, SourceTaint::Return),
            Some((name, kind)) => {
                let slot = kind
                    .strip_prefix("out")
                    .and_then(|slot| slot.parse::<usize>().ok())
                    .ok_or_else(|| format!("`{kind}` is neither `ret` nor `outN`"))?;
                (name, SourceTaint::OutSlot(slot))
            }
        };
        let name = name.trim();
        if name.is_empty() {
            return Err("source name is empty".to_string());
        }
        Ok(Self {
            name: name.to_string(),
            taint,
        })
    }
}

/// One `printf` conversion that consumes an argument: the conversion
/// character, or `*` for a width/precision argument.
pub fn printf_conversions(format: &str) -> Vec<String> {
    const MAX: usize = 32;
    let bytes = format.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() && out.len() < MAX {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if bytes.get(i) == Some(&b'%') {
            i += 1;
            continue;
        }
        while i < bytes.len() && b"-+ #0'".contains(&bytes[i]) {
            i += 1;
        }
        if bytes.get(i) == Some(&b'*') {
            out.push("*".to_string());
            i += 1;
        }
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if bytes.get(i) == Some(&b'.') {
            i += 1;
            if bytes.get(i) == Some(&b'*') {
                out.push("*".to_string());
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        while i < bytes.len() && b"hlLqjzt".contains(&bytes[i]) {
            i += 1;
        }
        if let Some(&conversion) = bytes.get(i) {
            if conversion.is_ascii_alphabetic() {
                out.push(format!("%{}", conversion as char));
            }
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_import_name_strips_versions_and_thunk_prefixes() {
        assert_eq!(canonical_import_name("system@GLIBC_2.2.5"), "system");
        assert_eq!(canonical_import_name("memcpy@@GLIBC_2.14"), "memcpy");
        assert_eq!(canonical_import_name("__imp_system"), "system");
        assert_eq!(canonical_import_name("_system"), "system");
        assert_eq!(canonical_import_name("KERNEL32.dll!WinExec"), "WinExec");
        assert_eq!(canonical_import_name("__sprintf_chk"), "__sprintf_chk");
    }

    #[test]
    fn sink_and_source_specs_parse() {
        let sink: SinkSpec = "doSystemCmd:0,1".parse().unwrap();
        assert_eq!(sink.slots, vec![0, 1]);
        assert_eq!("system".parse::<SinkSpec>().unwrap().slots, vec![0]);
        assert!("x:a".parse::<SinkSpec>().is_err());
        assert_eq!(
            "nvram_get".parse::<SourceSpec>().unwrap().taint,
            SourceTaint::Return
        );
        assert_eq!(
            "websGetVar:ret".parse::<SourceSpec>().unwrap().taint,
            SourceTaint::Return
        );
        assert_eq!(
            "recv:out1".parse::<SourceSpec>().unwrap().taint,
            SourceTaint::OutSlot(1)
        );
        assert!("recv:in1".parse::<SourceSpec>().is_err());
    }

    #[test]
    fn printf_conversions_count_argument_consumers() {
        assert_eq!(printf_conversions("ping -c 1 %s"), vec!["%s"]);
        assert_eq!(printf_conversions("%d"), vec!["%d"]);
        assert_eq!(
            printf_conversions("100%% %-*.*s %lu"),
            vec!["*", "*", "%s", "%u"]
        );
        assert!(printf_conversions("no conversions %%").is_empty());
    }
}

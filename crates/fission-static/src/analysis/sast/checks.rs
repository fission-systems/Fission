//! Rule evaluation over normalized call-site facts.
//!
//! Both the source frontends and the binary adapter produce [`SiteFacts`].
//! Every check is a pure function of one site, so binary and source results
//! apply the same written rule to the same shape.

use std::collections::BTreeMap;

use super::catalog::{
    bounded_copy, check_spec, command_slot, format_slot, is_dangerous_routine, unbounded_copy,
};
use super::ir::Language;
use super::model::{
    ArgumentReport, CheckResult, FindingOrigin, OriginFact, ResultLocation, ResultTier,
};

#[derive(Debug, Clone, Default)]
pub(crate) struct ArgumentFacts {
    pub storage: Option<String>,
    pub conversion: Option<String>,
    pub origins: Vec<OriginFact>,
    pub tainted: bool,
    /// Destination is a local stack buffer / frame address.
    pub is_frame: bool,
    pub frame_offset: Option<i64>,
    /// Bytes between the buffer and the saved return address (binary) or
    /// declared local array size (source), when known.
    pub room: Option<u64>,
    /// Why `room` is unknown even though the destination is a frame buffer.
    pub frame_room_unknown: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct SiteFacts {
    pub origin: FindingOrigin,
    pub language: Language,
    pub sink: String,
    pub function: Option<String>,
    pub location: ResultLocation,
    pub source_location: Option<ResultLocation>,
    pub arguments: BTreeMap<usize, ArgumentFacts>,
    pub flow: Vec<ResultLocation>,
    /// Stable seed for the result fingerprint: binary function bytes hash or
    /// source path + function identity.
    pub fingerprint_seed: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LiteralState {
    Pure(String),
    NonLiteral,
    Unknown(String),
}

impl ArgumentFacts {
    fn is_tainted(&self) -> bool {
        self.tainted || self.origins.iter().any(origin_is_source)
    }

    fn literal_state(&self) -> LiteralState {
        let mut literals: Vec<String> = Vec::new();
        let mut non_literal = false;
        let mut unknown: Option<String> = None;
        if self.origins.is_empty() {
            return LiteralState::Unknown("no_origin".to_string());
        }
        for origin in &self.origins {
            classify_origin(origin, &mut literals, &mut non_literal, &mut unknown);
        }
        if non_literal {
            return LiteralState::NonLiteral;
        }
        if !literals.is_empty() {
            literals.sort();
            literals.dedup();
            return LiteralState::Pure(if literals.len() == 1 {
                literals.remove(0)
            } else {
                literals.join(" | ")
            });
        }
        LiteralState::Unknown(unknown.unwrap_or_else(|| "no_origin".to_string()))
    }

    fn constant_values(&self) -> Option<Vec<i64>> {
        if self.origins.is_empty() {
            return None;
        }
        let mut values = Vec::new();
        for origin in &self.origins {
            match origin {
                OriginFact::Constant { value } => values.push(parse_constant(value)?),
                _ => return None,
            }
        }
        Some(values)
    }

    fn report(&self, slot: usize) -> ArgumentReport {
        let literal_state = self.literal_state();
        let string_literal = match &literal_state {
            LiteralState::Pure(text) => Some(text.clone()),
            _ => None,
        };
        let constant = self
            .constant_values()
            .and_then(|values| (values.len() == 1).then(|| values[0].to_string()));
        let mut origins = self.origins.clone();
        origins.sort();
        origins.dedup();
        ArgumentReport {
            slot,
            storage: self.storage.clone(),
            conversion: self.conversion.clone(),
            origins,
            tainted: self.is_tainted(),
            string_literal,
            constant,
            frame_offset: self.frame_offset,
            room: self.room,
        }
    }
}

fn origin_is_source(origin: &OriginFact) -> bool {
    match origin {
        OriginFact::Source { .. } => true,
        OriginFact::Adjusted { base } => origin_is_source(base),
        _ => false,
    }
}

fn classify_origin(
    origin: &OriginFact,
    literals: &mut Vec<String>,
    non_literal: &mut bool,
    unknown: &mut Option<String>,
) {
    match origin {
        OriginFact::StringLiteral { text } => literals.push(text.clone()),
        OriginFact::Unknown { reason } => {
            if unknown.is_none() {
                *unknown = Some(reason.clone());
            }
        }
        OriginFact::NonLiteral { .. } => *non_literal = true,
        OriginFact::Adjusted { base } => match base.as_ref() {
            OriginFact::Unknown { reason } => {
                if unknown.is_none() {
                    *unknown = Some(reason.clone());
                }
            }
            // Pointer arithmetic on a literal or a source is no longer a
            // direct literal; a source stays tainted through `is_tainted`.
            _ => *non_literal = true,
        },
        OriginFact::Source { .. }
        | OriginFact::Constant { .. }
        | OriginFact::LocalBuffer { .. }
        | OriginFact::Parameter { .. }
        | OriginFact::CallReturn { .. }
        | OriginFact::Global { .. }
        | OriginFact::Memory { .. } => *non_literal = true,
    }
}

fn parse_constant(text: &str) -> Option<i64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .ok()
            .and_then(|value| i64::try_from(value).ok())
    } else {
        text.parse::<i64>().ok()
    }
}

/// Run every check over one site. Results are deterministic for a site.
pub(crate) fn evaluate_site(site: &SiteFacts) -> Vec<CheckResult> {
    let mut results = Vec::new();

    if let Some(slot) = command_slot(&site.sink)
        && let Some(arg) = site.arguments.get(&slot)
    {
        if arg.is_tainted() {
            results.push(result(
                site,
                "command-from-input",
                ResultTier::Lead,
                "command_slot_reaches_source",
                vec![slot],
                None,
            ));
        } else if let LiteralState::Unknown(reason) = arg.literal_state() {
            results.push(result(
                site,
                "command-from-input",
                ResultTier::Unknown,
                "command_slot_origin_unknown",
                vec![slot],
                Some(reason),
            ));
        }

        match arg.literal_state() {
            LiteralState::Pure(_) => {}
            LiteralState::NonLiteral => results.push(result(
                site,
                "command-not-literal",
                ResultTier::Lead,
                "command_slot_not_literal",
                vec![slot],
                None,
            )),
            LiteralState::Unknown(reason) => results.push(result(
                site,
                "command-not-literal",
                ResultTier::Unknown,
                "command_slot_origin_unknown",
                vec![slot],
                Some(reason),
            )),
        }
    }

    if let Some(slot) = format_slot(&site.sink)
        && let Some(arg) = site.arguments.get(&slot)
    {
        match arg.literal_state() {
            LiteralState::Pure(_) => {}
            LiteralState::NonLiteral => results.push(result(
                site,
                "format-not-literal",
                ResultTier::Lead,
                "format_slot_not_literal",
                vec![slot],
                None,
            )),
            LiteralState::Unknown(reason) => results.push(result(
                site,
                "format-not-literal",
                ResultTier::Unknown,
                "format_origin_unknown",
                vec![slot],
                Some(reason),
            )),
        }
    }

    if let Some((dest, source)) = unbounded_copy(&site.sink)
        && let Some(dest_arg) = site.arguments.get(&dest)
        && dest_arg.is_frame
    {
        results.extend(unbounded_copy_result(site, dest, source, dest_arg));
    }

    if let Some((dest, _source, length)) = bounded_copy(&site.sink)
        && let Some(dest_arg) = site.arguments.get(&dest)
        && dest_arg.is_frame
        && let Some(length_arg) = site.arguments.get(&length)
    {
        results.extend(length_copy_result(site, dest, length, dest_arg, length_arg));
    }

    if is_dangerous_routine(&site.sink) {
        let slots = site.arguments.keys().copied().collect();
        results.push(result(
            site,
            "dangerous-routine",
            ResultTier::Lead,
            "routine_has_no_bound",
            slots,
            None,
        ));
    }

    results
}

fn unbounded_copy_result(
    site: &SiteFacts,
    dest: usize,
    source: Option<usize>,
    dest_arg: &ArgumentFacts,
) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let Some(source_slot) = source else {
        // `gets` writes input into the buffer with no length argument.
        let tier = if dest_arg.room.is_some() {
            ResultTier::Lead
        } else {
            ResultTier::Unknown
        };
        let reason = dest_arg.frame_room_unknown.clone();
        results.push(result(
            site,
            "stack-copy-unbounded",
            tier,
            if tier == ResultTier::Lead {
                "routine_writes_input_without_bound"
            } else {
                "frame_room_unknown"
            },
            vec![dest],
            reason,
        ));
        return results;
    };

    let mut data_slots: Vec<usize> = vec![source_slot];
    if format_slot(&site.sink) == Some(source_slot) {
        // `sprintf`/`vsprintf`: every argument after the format can expand
        // into the destination.
        data_slots.extend(
            site.arguments
                .keys()
                .copied()
                .filter(|slot| *slot > source_slot && *slot != dest),
        );
        data_slots.sort_unstable();
        data_slots.dedup();
    }
    let data_args: Vec<(usize, &ArgumentFacts)> = data_slots
        .iter()
        .filter_map(|slot| site.arguments.get(slot).map(|arg| (*slot, arg)))
        .collect();
    if data_args.is_empty() {
        return results;
    }

    let tainted_slots: Vec<usize> = data_args
        .iter()
        .filter(|(_, arg)| arg.is_tainted())
        .map(|(slot, _)| *slot)
        .collect();
    let mut matched_slots = vec![dest];
    matched_slots.extend(tainted_slots.iter().copied());
    matched_slots.sort_unstable();
    matched_slots.dedup();

    if !tainted_slots.is_empty() {
        let tier = if dest_arg.room.is_some() {
            ResultTier::Lead
        } else {
            ResultTier::Unknown
        };
        let reason = dest_arg.frame_room_unknown.clone();
        results.push(result(
            site,
            "stack-copy-unbounded",
            tier,
            if tier == ResultTier::Lead {
                "source_into_frame_buffer"
            } else {
                "frame_room_unknown"
            },
            matched_slots,
            reason,
        ));
        return results;
    }

    let mut has_non_literal = false;
    let mut unknown: Option<String> = None;
    let mut literal_text = String::new();
    for (_, arg) in &data_args {
        match arg.literal_state() {
            LiteralState::Pure(text) => literal_text.push_str(&text),
            LiteralState::NonLiteral => has_non_literal = true,
            LiteralState::Unknown(reason) => {
                if unknown.is_none() {
                    unknown = Some(reason);
                }
            }
        }
    }

    if has_non_literal {
        let tier = if dest_arg.room.is_some() {
            ResultTier::Lead
        } else {
            ResultTier::Unknown
        };
        let reason = dest_arg.frame_room_unknown.clone();
        results.push(result(
            site,
            "stack-copy-unbounded",
            tier,
            if tier == ResultTier::Lead {
                "non_literal_source_into_frame_buffer"
            } else {
                "frame_room_unknown"
            },
            {
                let mut slots = vec![dest];
                slots.extend(data_slots.iter().copied());
                slots.sort_unstable();
                slots.dedup();
                slots
            },
            reason,
        ));
        return results;
    }

    if let Some(reason) = unknown {
        results.push(result(
            site,
            "stack-copy-unbounded",
            ResultTier::Unknown,
            "source_origin_unknown",
            {
                let mut slots = vec![dest];
                slots.extend(data_slots.iter().copied());
                slots.sort_unstable();
                slots.dedup();
                slots
            },
            Some(reason),
        ));
        return results;
    }

    let Some(room) = dest_arg.room else {
        results.push(result(
            site,
            "stack-copy-unbounded",
            ResultTier::Unknown,
            "frame_room_unknown",
            {
                let mut slots = vec![dest];
                slots.extend(data_slots.iter().copied());
                slots.sort_unstable();
                slots.dedup();
                slots
            },
            dest_arg.frame_room_unknown.clone(),
        ));
        return results;
    };

    // A literal source whose bytes plus the NUL terminator fit the room
    // suppresses the result; this is the main noise filter.
    let needed = literal_text.len() as u64 + 1;
    if needed > room {
        let mut slots = vec![dest];
        slots.extend(data_slots.iter().copied());
        slots.sort_unstable();
        slots.dedup();
        results.push(result(
            site,
            "stack-copy-unbounded",
            ResultTier::Lead,
            "literal_exceeds_frame_room",
            slots,
            None,
        ));
    }
    results
}

fn length_copy_result(
    site: &SiteFacts,
    dest: usize,
    length: usize,
    dest_arg: &ArgumentFacts,
    length_arg: &ArgumentFacts,
) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let mut slots = vec![dest, length];
    slots.sort_unstable();
    slots.dedup();
    if length_arg.is_tainted() {
        let tier = if dest_arg.room.is_some() {
            ResultTier::Lead
        } else {
            ResultTier::Unknown
        };
        let reason = dest_arg.frame_room_unknown.clone();
        results.push(result(
            site,
            "stack-copy-length",
            tier,
            if tier == ResultTier::Lead {
                "length_from_source"
            } else {
                "frame_room_unknown"
            },
            slots,
            reason,
        ));
        return results;
    }
    if let Some(constants) = length_arg.constant_values() {
        let Some(room) = dest_arg.room else {
            results.push(result(
                site,
                "stack-copy-length",
                ResultTier::Unknown,
                "frame_room_unknown",
                slots,
                dest_arg.frame_room_unknown.clone(),
            ));
            return results;
        };
        if constants.iter().any(|value| *value > room as i64) {
            results.push(result(
                site,
                "stack-copy-length",
                ResultTier::Lead,
                "constant_length_exceeds_frame_room",
                slots,
                None,
            ));
        }
        return results;
    }
    if let LiteralState::Unknown(reason) = length_arg.literal_state() {
        results.push(result(
            site,
            "stack-copy-length",
            ResultTier::Unknown,
            "length_origin_unknown",
            slots,
            Some(reason),
        ));
    }
    results
}

fn result(
    site: &SiteFacts,
    check_id: &str,
    tier: ResultTier,
    basis: &str,
    slots: Vec<usize>,
    reason: Option<String>,
) -> CheckResult {
    let spec = check_spec(check_id).expect("known check id");
    let arguments = slots
        .iter()
        .filter_map(|slot| site.arguments.get(slot).map(|arg| arg.report(*slot)))
        .collect();
    let fingerprint = fingerprint(check_id, &site.sink, &slots, &site.fingerprint_seed);
    CheckResult {
        check: check_id.to_string(),
        cwe: spec.cwe.to_string(),
        tier,
        basis: basis.to_string(),
        origin: site.origin,
        language: site.language,
        function: site.function.clone(),
        location: site.location.clone(),
        sink: site.sink.clone(),
        slots,
        arguments,
        source_location: site.source_location.clone(),
        flow: site.flow.clone(),
        reason,
        evidence_id: None,
        observed_labels: Vec::new(),
        fingerprint,
    }
}

pub(crate) fn fingerprint(check_id: &str, sink: &str, slots: &[usize], seed: &str) -> String {
    let mut input = String::new();
    input.push_str(check_id);
    input.push('\0');
    input.push_str(sink);
    input.push('\0');
    for (index, slot) in slots.iter().enumerate() {
        if index > 0 {
            input.push(',');
        }
        input.push_str(&slot.to_string());
    }
    input.push('\0');
    input.push_str(seed);
    hex(&fission_util::sha256::sha256(input.as_bytes()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

//! `fission_cli call`: run one function in the emulator with chosen
//! arguments. The machinery is `fission_dir::EmulatorHarness`, the same
//! harness `verify`'s ground-truth tier calls functions through; this command
//! hands it the caller's arguments instead of generated ones.

use crate::cli::args::{CallArgs, CallArgumentKind, CallArgumentPosition};
use anyhow::{Context, Result};
use serde_json::{Value, json};

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

/// How a plain call ended, as fields.
fn outcome_json(outcome: &fission_dir::CallOutcome) -> Value {
    match outcome {
        fission_dir::CallOutcome::Returned(value) => {
            json!({ "outcome": "returned", "return_value": hex(*value) })
        }
        fission_dir::CallOutcome::HitBudget => json!({ "outcome": "instruction_budget" }),
        fission_dir::CallOutcome::ProcessExited => json!({ "outcome": "process_exited" }),
        fission_dir::CallOutcome::Other(reason) => {
            json!({ "outcome": "stopped", "reason": format!("{reason:?}") })
        }
    }
}

/// How a stubbed call ended, with every call it made and every byte it
/// stored outside its own frame.
fn stubbed_json(run: &fission_dir::StubbedRun) -> Value {
    let mut out = match &run.end {
        fission_dir::StubbedEnd::Returned(value) => {
            json!({ "outcome": "returned", "return_value": hex(*value) })
        }
        fission_dir::StubbedEnd::NoReturnCall(site) => {
            json!({ "outcome": "no_return_call", "at": hex(*site) })
        }
        fission_dir::StubbedEnd::LeftDecodedCode(at) => {
            json!({ "outcome": "left_decoded_code", "at": hex(*at) })
        }
        fission_dir::StubbedEnd::Other(outcome) => outcome_json(outcome),
    };
    out["calls"] = run
        .calls
        .iter()
        .map(|call| {
            json!({
                "site": hex(call.site),
                "args": call.args.iter().map(|a| hex(*a)).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>()
        .into();
    out["writes"] = run
        .writes
        .iter()
        .map(|(address, byte)| json!({ "address": hex(*address), "byte": format!("{byte:02x}") }))
        .collect::<Vec<_>>()
        .into();
    out
}

pub(crate) fn run(args: &CallArgs) -> Result<()> {
    let binary = super::load::load_program(&super::load::LoadRequest {
        path: &args.binary,
        flags: &args.load,
        unpack: true,
        archive_listing: false,
        require_resources: true,
        verbose: false,
    })?
    .program()?
    .binary;
    let address = match (args.addr, args.name.as_deref()) {
        (Some(address), _) => address,
        (None, Some(name)) => {
            let mut binary = binary.clone();
            fission_static::analysis::discover_functions_with_runtime(&mut binary);
            super::function_select::select_function_address_by_name(&binary, name)?
        }
        (None, None) => anyhow::bail!("give --addr or --name"),
    };

    // What runs is the file as it is, loaded with the options `decomp` takes.
    // Nothing here is compared with a tree, so a position-independent image is
    // placed as a process has it: a null dereference faults (#2952).
    let image = super::load::load_execution_image(&args.binary, &args.load)?;
    let mut harness = fission_dir::EmulatorHarness::from_binary_with_placement(
        image,
        Some(args.max_inst),
        fission_emulator::os::linux::image_info::PiePlacement::Process,
    )
    .context("failed to set up the emulator for this binary")?;
    harness.set_host_files(args.host_files.into());

    let argument_order = if args.argument_order.is_empty() {
        (0..args.args.len())
            .map(|value_index| CallArgumentPosition {
                kind: CallArgumentKind::Integer,
                value_index,
            })
            .chain(
                (0..args.arg_strs.len()).map(|value_index| CallArgumentPosition {
                    kind: CallArgumentKind::String,
                    value_index,
                }),
            )
            .chain(
                (0..args.arg_bytes.len()).map(|value_index| CallArgumentPosition {
                    kind: CallArgumentKind::Bytes,
                    value_index,
                }),
            )
            .collect::<Vec<_>>()
    } else {
        args.argument_order.clone()
    };
    let mut scratch = Vec::new();
    let mut string_offsets = vec![None; args.arg_strs.len()];
    let mut byte_offsets = vec![None; args.arg_bytes.len()];
    for argument in &argument_order {
        match argument.kind {
            CallArgumentKind::Integer => {}
            CallArgumentKind::String => {
                let value = args
                    .arg_strs
                    .get(argument.value_index)
                    .context("invalid string argument order")?;
                string_offsets[argument.value_index] = Some(scratch.len());
                scratch.extend_from_slice(value.as_bytes());
                scratch.push(0);
            }
            CallArgumentKind::Bytes => {
                let value = args
                    .arg_bytes
                    .get(argument.value_index)
                    .context("invalid byte argument order")?;
                byte_offsets[argument.value_index] = Some(scratch.len());
                scratch.extend_from_slice(value);
            }
        }
    }
    let scratch_base =
        if string_offsets.iter().any(Option::is_some) || byte_offsets.iter().any(Option::is_some) {
            Some(harness.install_scratch(&scratch)?)
        } else {
            None
        };
    let mut call_args = Vec::with_capacity(argument_order.len());
    for argument in &argument_order {
        let value = match argument.kind {
            CallArgumentKind::Integer => *args
                .args
                .get(argument.value_index)
                .context("invalid integer argument order")?,
            CallArgumentKind::String => scratch_base
                .context("string arguments need guest memory")?
                .checked_add(
                    string_offsets[argument.value_index].context("missing string offset")? as u64,
                )
                .context("string argument address overflow")?,
            CallArgumentKind::Bytes => scratch_base
                .context("byte arguments need guest memory")?
                .checked_add(
                    byte_offsets[argument.value_index].context("missing byte offset")? as u64,
                )
                .context("byte argument address overflow")?,
        };
        call_args.push(value);
    }

    let mut report = json!({
        "address": hex(address),
        "args": call_args.iter().map(|a| hex(*a)).collect::<Vec<_>>(),
    });
    let sites = match args.stub_calls {
        None => None,
        Some(value) => Some((
            value,
            fission_dir::call_sites(&binary, address)
                .context("failed to decode the function's calls")?,
        )),
    };
    // A value computed from one nothing answered is not the function's.
    let (mut result, unanswered) = harness.run_past_unanswered(|harness| match &sites {
        None => Ok(outcome_json(&harness.call(address, &call_args)?)),
        Some((value, flow)) => {
            let stubbed = harness.call_stubbed(address, &call_args, flow, &|_| *value)?;
            let mut result = stubbed_json(&stubbed);
            result["stub_return"] = hex(*value).into();
            Ok(result)
        }
    })?;
    if !unanswered.is_empty() {
        result["unanswered"] = unanswered.into();
    }
    if let (Value::Object(report), Value::Object(result)) = (&mut report, result) {
        report.extend(result);
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "call 0x{address:x}({}): {}",
            call_args
                .iter()
                .map(|a| hex(*a))
                .collect::<Vec<_>>()
                .join(", "),
            match report["outcome"].as_str() {
                Some("returned") => format!(
                    "returned {}",
                    report["return_value"].as_str().unwrap_or("?")
                ),
                Some(other) => other.replace('_', " "),
                None => "?".into(),
            }
        );
        if let Some(calls) = report["calls"].as_array() {
            for call in calls {
                println!("  call at {}: {}", call["site"], call["args"]);
            }
        }
        if let Some(names) = report["unanswered"].as_array() {
            println!(
                "  the emulator does not answer {}; the result was the same for the other values tried in its place",
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::cli::args::parse_call_argument;

    #[test]
    fn arguments_take_decimal_hex_and_negative_values() {
        assert_eq!(parse_call_argument("42"), Ok(42));
        assert_eq!(parse_call_argument("0x2a"), Ok(42));
        assert_eq!(parse_call_argument("-1"), Ok(u64::MAX));
        assert!(parse_call_argument("forty-two").is_err());
    }
}

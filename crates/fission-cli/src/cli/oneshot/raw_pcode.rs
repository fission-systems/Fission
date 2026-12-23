use fission_decompiler::{PcodeFunction, PcodeOp, Varnode};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::{
    DecodeContract, DecodeStopReason, DecodedPcodeFunction, RuntimeSleighFrontend,
};
use fission_static::analysis::control_flow_facts::decode_memory_context_for;
use fission_static::analysis::decode_context_for_address;
use std::collections::BTreeMap;
use std::io::{self, Write};

pub(super) fn emit_raw_pcode(
    binary: &LoadedBinary,
    addr: u64,
    max_bytes: usize,
    instruction_limit: usize,
    continue_past_indirect: bool,
    optimize: bool,
    json: bool,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let (decode_addr, mut lifted) = lift_raw_pcode(
        binary,
        addr,
        max_bytes,
        instruction_limit,
        continue_past_indirect,
    )?;

    let optimization_rewrites = if optimize {
        let mut opt = fission_decompiler::PcodeOptimizer::new(
            fission_decompiler::PcodeOptimizerConfig::default(),
        );
        Some(opt.optimize(&mut lifted.function))
    } else {
        None
    };

    if json {
        let mut result = serde_json::json!({
            "entry_address": format!("0x{:x}", addr),
            "decode_address": format!("0x{:x}", decode_addr),
            "decoded_instructions": lifted.decoded_instructions,
            "stop_reason": decode_stop_reason_label(lifted.stop_reason),
            "template_source_counts": lifted.template_source_counts,
            "pcode": lifted.function,
        });
        if let Some(rewrites) = optimization_rewrites
            && let Some(obj) = result.as_object_mut()
        {
            obj.insert("optimized".to_string(), serde_json::json!(true));
            obj.insert(
                "optimization_rewrites".to_string(),
                serde_json::json!(rewrites),
            );
        }
        let json_output = serde_json::to_string_pretty(&result).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {e}"),
            )
        })?;
        writeln!(stdout, "{json_output}")?;
    } else {
        write!(
            stdout,
            "{}",
            render_pcode_text(
                addr,
                decode_addr,
                lifted.decoded_instructions,
                lifted.stop_reason,
                &lifted.template_source_counts,
                optimization_rewrites,
                &lifted.function,
            )
        )?;
    }
    Ok(())
}

pub(super) fn lift_raw_pcode(
    binary: &LoadedBinary,
    addr: u64,
    max_bytes: usize,
    instruction_limit: usize,
    continue_past_indirect: bool,
) -> io::Result<(u64, DecodedPcodeFunction)> {
    let frontend = runtime_frontend_for_binary(binary)?;
    let address_state = frontend.normalize_low_bit_code_address(addr);
    let decode_addr = address_state.address;
    let context_override =
        decode_context_for_address(binary, &frontend, addr, address_state.context_override);
    let max_bytes = binary
        .available_execution_bytes(decode_addr)
        .map(|available| max_bytes.min(available).max(1))
        .unwrap_or(max_bytes.max(1));
    let bytes = binary.view_bytes(decode_addr, max_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("unable to read bytes at 0x{decode_addr:x}"),
        )
    })?;
    let contract = if continue_past_indirect {
        DecodeContract::decomp_function(instruction_limit)
    } else {
        DecodeContract::strict_function(instruction_limit)
    };
    let memory_context = decode_memory_context_for(binary, decode_addr, max_bytes);
    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            decode_addr,
            contract,
            &memory_context,
            context_override,
        )
        .map_err(to_io_error)?;
    Ok((decode_addr, lifted))
}

fn runtime_frontend_for_binary(binary: &LoadedBinary) -> io::Result<RuntimeSleighFrontend> {
    let load_spec = binary.load_spec().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("missing Ghidra load spec for '{}'", binary.path),
        )
    })?;
    RuntimeSleighFrontend::new_for_load_spec(load_spec).map_err(to_io_error)
}

fn to_io_error<E>(err: E) -> io::Error
where
    E: std::fmt::Display,
{
    io::Error::new(io::ErrorKind::Other, err.to_string())
}

fn render_pcode_text(
    entry_address: u64,
    decode_address: u64,
    decoded_instructions: usize,
    stop_reason: DecodeStopReason,
    template_source_counts: &BTreeMap<String, usize>,
    optimization_rewrites: Option<usize>,
    pcode: &PcodeFunction,
) -> String {
    let mut out = String::new();
    let opt_suffix = match optimization_rewrites {
        Some(rewrites) => format!(" optimized={rewrites}"),
        None => String::new(),
    };
    out.push_str(&format!(
        "// raw p-code entry=0x{entry_address:x} decode=0x{decode_address:x} instructions={decoded_instructions} stop={} template_sources={}{opt_suffix}\n",
        decode_stop_reason_label(stop_reason),
        format_template_source_counts(template_source_counts)
    ));
    for block in &pcode.blocks {
        out.push_str(&format!(
            "block_{} @ 0x{:x}\n",
            block.index, block.start_address
        ));
        for op in &block.ops {
            out.push_str(&format!("  {}\n", format_pcode_op(op)));
        }
    }
    out
}

fn format_template_source_counts(counts: &BTreeMap<String, usize>) -> String {
    if counts.is_empty() {
        return "none".to_string();
    }
    counts
        .iter()
        .map(|(source, count)| format!("{source}:{count}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn format_pcode_op(op: &PcodeOp) -> String {
    let out_vn = op
        .output
        .as_ref()
        .map(format_varnode)
        .unwrap_or_else(|| "-".to_string());
    let in_vn = op
        .inputs
        .iter()
        .map(format_varnode)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[{:04}] 0x{:x} {:?}  {} <- {}",
        op.seq_num, op.address, op.opcode, out_vn, in_vn
    )
}

fn format_varnode(vn: &Varnode) -> String {
    if vn.is_constant {
        format!("const(0x{:x}:{})", vn.constant_val as u64, vn.size)
    } else {
        format!(
            "v(space={},off=0x{:x},size={})",
            vn.space_id, vn.offset, vn.size
        )
    }
}

pub(super) fn decode_stop_reason_label(reason: DecodeStopReason) -> &'static str {
    match reason {
        DecodeStopReason::TerminalControlFlow => "terminal_control_flow",
        DecodeStopReason::IndirectBranchHalt => "indirect_branch_halt",
        DecodeStopReason::InputExhausted => "input_exhausted",
        DecodeStopReason::InstructionLimit => "instruction_limit",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_pcode_text_header_reports_template_source_counts() {
        let counts = BTreeMap::from([("sla_construct_tpl".to_string(), 8usize)]);
        let text = render_pcode_text(
            0x100001,
            0x100000,
            8,
            DecodeStopReason::InstructionLimit,
            &counts,
            None,
            &PcodeFunction { blocks: Vec::new() },
        );

        assert!(text.contains("entry=0x100001"));
        assert!(text.contains("decode=0x100000"));
        assert!(text.contains("template_sources=sla_construct_tpl:8"));
    }

    #[test]
    fn raw_pcode_text_header_names_missing_template_source_counts() {
        assert_eq!(format_template_source_counts(&BTreeMap::new()), "none");
    }
}

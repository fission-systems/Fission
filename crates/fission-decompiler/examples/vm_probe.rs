use fission_decompiler::vm::{
    VmDevirtConfig, VmRegisterLayout, analyze_register_vm_handlers, analyze_vm_handlers,
    decode_register_vm_bytecode, decode_threaded_delta_stream, discover_handler_layout,
    discover_threaded_dispatch, extract_opcode_fetch, extract_threaded_delta_program,
    extract_threaded_vm_entry, extract_vm_entry, lower_lifted_cfg_to_pcode, render_vm_nir,
    trace_register_vm_cfg, trace_threaded_handler_block,
};
use fission_loader::loader::LoadedBinary;

fn parse_entry_arg(arg: &str) -> Option<u64> {
    let hex = arg.strip_prefix("0x").or_else(|| arg.strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let path = &args[i];
        let entry_arg = args.get(i + 1).and_then(|s| parse_entry_arg(s));
        i += if entry_arg.is_some() { 2 } else { 1 };
        println!("=== {path}");
        let binary = match LoadedBinary::from_file(&path) {
            Ok(binary) => binary,
            Err(error) => {
                println!("  load error: {error}");
                continue;
            }
        };
        let Some(report) = binary.vm_protection.as_ref() else {
            println!("  vm_protection: none");
            continue;
        };
        println!(
            "  vm_protection: verdict={:?} family={:?} signals={:?} ranges={} functions={} patterns={}",
            report.verdict,
            report.family,
            report.signals.iter().map(|s| s.kind).collect::<Vec<_>>(),
            report.virtualized_ranges.len(),
            report.virtualized_functions.len(),
            report.handler_patterns.len(),
        );
        let config = VmDevirtConfig::default();
        match discover_handler_layout(&binary, &config) {
            Ok(Some(layout)) => {
                println!(
                    "  layout: site={:#x} table={:#x} entries={}",
                    layout.dispatcher_site,
                    layout.handler_table,
                    layout.handler_entries.len()
                );
                let regs = VmRegisterLayout::default();
                match analyze_register_vm_handlers(&binary, &layout, &regs, 24) {
                    Ok(reg_analysis) => {
                        println!(
                            "  reg_analysis: unique={} classified={} unresolved={} shared_tails={:?}",
                            reg_analysis.unique_handlers.len(),
                            reg_analysis.classified_count,
                            reg_analysis.unresolved_count,
                            reg_analysis
                                .shared_tails
                                .iter()
                                .map(|a| format!("{a:#x}"))
                                .collect::<Vec<_>>(),
                        );
                        for h in &reg_analysis.unique_handlers {
                            if let Some(op) = h.op {
                                let exit_info = if h.exit_registers.is_empty() {
                                    String::new()
                                } else {
                                    format!(
                                        " exit_regs={:?}",
                                        h.exit_registers
                                            .iter()
                                            .map(|r| format!(
                                                "{}:+{:#x}",
                                                r.register, r.stack_offset
                                            ))
                                            .collect::<Vec<_>>()
                                    )
                                };
                                println!(
                                    "    {:#x}: {:?} (blocks={}, ops={}, tail={}){exit_info}",
                                    h.entry,
                                    op,
                                    h.blocks_traced,
                                    h.ops_inspected,
                                    h.hit_dispatch_tail
                                );
                            } else {
                                println!(
                                    "    {:#x}: UNRESOLVED (blocks={}, ops={}, tail={}) {}",
                                    h.entry,
                                    h.blocks_traced,
                                    h.ops_inspected,
                                    h.hit_dispatch_tail,
                                    h.reason.as_deref().unwrap_or("")
                                );
                            }
                        }
                        match extract_opcode_fetch(&binary, &reg_analysis) {
                            Ok(fetch) => {
                                println!(
                                    "  opcode_fetch: tail={:#x} byte_offset={} vip_step={} key_width={} uses_key={}",
                                    fetch.entry,
                                    fetch.byte_offset,
                                    fetch.vip_step,
                                    fetch.key_write_width,
                                    fetch.opcode_expr.uses_key()
                                );
                                if let Some(entry_va) = entry_arg {
                                    match extract_vm_entry(&binary, &reg_analysis, entry_va) {
                                        Ok(entry_state) => {
                                            let entry_regs: Vec<String> = entry_state
                                                .entry_registers
                                                .iter()
                                                .map(|r| {
                                                    format!("{}:+{:#x}", r.register, r.stack_offset)
                                                })
                                                .collect();
                                            println!(
                                                "  vm_entry: stub={:#x} vip={:#x} key={:#x} table={:?} tail={:?} entry_regs={:?}",
                                                entry_state.entry_stub,
                                                entry_state.vip_start,
                                                entry_state.key_start,
                                                entry_state.table_base.map(|v| format!("{v:#x}")),
                                                entry_state.fetch_tail.map(|v| format!("{v:#x}")),
                                                entry_regs,
                                            );
                                            let stream = decode_register_vm_bytecode(
                                                &binary,
                                                &reg_analysis,
                                                &fetch,
                                                &entry_state,
                                                1024,
                                            );
                                            let aligned_reg = stream
                                                .instructions
                                                .iter()
                                                .filter(|ins| {
                                                    matches!(
                                                        ins.op,
                                                        fission_decompiler::vm::VmRegisterHandlerOp::LoadReg { width: 8, .. }
                                                            | fission_decompiler::vm::VmRegisterHandlerOp::StoreReg { width: 8, .. }
                                                    )
                                                })
                                                .collect::<Vec<_>>();
                                            let aligned_ok = aligned_reg
                                                .iter()
                                                .filter(|ins| {
                                                    ins.operand.is_some_and(|v| v % 8 == 0)
                                                })
                                                .count();
                                            println!(
                                                "  bytecode: decoded={} stop={} reg8_aligned={}/{}",
                                                stream.instructions.len(),
                                                stream.stop_reason,
                                                aligned_ok,
                                                aligned_reg.len(),
                                            );
                                            for ins in &stream.instructions {
                                                println!(
                                                    "    {:#x}: op={:#04x} ({:?}) operand={:?} key={:#x}->{:#x}",
                                                    ins.address,
                                                    ins.opcode,
                                                    ins.op,
                                                    ins.operand.map(|v| format!("{v:#x}")),
                                                    ins.key_before,
                                                    ins.key_after
                                                );
                                            }
                                            let cfg = trace_register_vm_cfg(
                                                &binary,
                                                &reg_analysis,
                                                &fetch,
                                                &entry_state,
                                                32,
                                                256,
                                            );
                                            println!("  cfg: blocks={}", cfg.blocks.len());
                                            for b in &cfg.blocks {
                                                println!(
                                                    "    block {:#x} (key={:#x}, ins={}, vsp_delta={}, vregs={}, exit={}, writes={}, calls={}): {:?} -> {:?}",
                                                    b.start_vip,
                                                    b.key_start,
                                                    b.instruction_count,
                                                    b.vsp_delta,
                                                    b.vreg_writes.len(),
                                                    b.exit_writes.len(),
                                                    b.mem_writes.len(),
                                                    b.calls.len(),
                                                    b.terminator,
                                                    b.successors
                                                        .iter()
                                                        .map(|s| format!("{s:#x}"))
                                                        .collect::<Vec<_>>()
                                                );
                                            }
                                            match lower_lifted_cfg_to_pcode(&cfg) {
                                                Ok(pcode) => {
                                                    let total_ops: usize = pcode
                                                        .blocks
                                                        .iter()
                                                        .map(|b| b.ops.len())
                                                        .sum();
                                                    println!(
                                                        "  lifted_pcode: valid blocks={} ops={total_ops}",
                                                        pcode.blocks.len()
                                                    );
                                                    match render_vm_nir(
                                                        &binary,
                                                        &pcode,
                                                        "vm_entry",
                                                        entry_state.entry_stub,
                                                    ) {
                                                        Ok(nir) => {
                                                            println!("  vm_nir:\n{nir}");
                                                        }
                                                        Err(e) => println!("  vm_nir error: {e}"),
                                                    }
                                                }
                                                Err(e) => println!("  lifted_pcode error: {e}"),
                                            }
                                        }
                                        Err(error) => println!("  vm_entry error: {error}"),
                                    }
                                }
                            }
                            Err(error) => println!("  opcode_fetch error: {error}"),
                        }
                    }
                    Err(error) => println!("  reg_analysis error: {error}"),
                }
            }
            Ok(None) => println!("  layout: no table-dispatch site"),
            Err(error) => println!("  layout error: {error}"),
        }
        if let Some(threaded) = discover_threaded_dispatch(&binary, 12) {
            let pairs: Vec<String> = threaded
                .add_jmp_sites
                .iter()
                .take(4)
                .map(|s| {
                    let delta = s
                        .delta_info
                        .as_ref()
                        .map(|d| {
                            format!(
                                "[sext4={} key={} ops={}]",
                                d.sign_extended_32,
                                d.updates_key_slot,
                                d.transform_ops.len()
                            )
                        })
                        .unwrap_or_default();
                    let prog = extract_threaded_delta_program(
                        &binary,
                        s.site.saturating_sub(3),
                        &s.target_reg,
                        &s.delta_reg,
                    )
                    .map(|p| {
                        format!(
                            "{{key={:?} vip={:?}:{:+} upd={:?} uses_key={}}}",
                            p.key_reg,
                            p.vip_reg,
                            p.vip_step,
                            p.key_update_op,
                            p.delta_expr.uses_key()
                        )
                    })
                    .unwrap_or_default();
                    format!(
                        "{:#x}:({}+={}){delta}{prog}",
                        s.site, s.target_reg, s.delta_reg
                    )
                })
                .collect();
            let first_prog = threaded.add_jmp_sites.iter().find_map(|s| {
                extract_threaded_delta_program(
                    &binary,
                    s.site.saturating_sub(3),
                    &s.target_reg,
                    &s.delta_reg,
                )
            });
            println!(
                "  threaded: sec={:?} reached={} hops={} jmp_reg={} jmp_mem={} sib8={} total={} add_jmp={} rel_threaded={} sample_pairs={:?}",
                threaded.dispatch_section,
                threaded.entry_reached_dispatch_section,
                threaded.entry_chain.len(),
                threaded.counts.jmp_reg,
                threaded.counts.jmp_mem_disp,
                threaded.counts.jmp_sib_scale8,
                threaded.counts.total_sites,
                threaded.add_jmp_count,
                threaded.has_relative_threaded_dispatch,
                pairs,
            );
            if let Some(prog) = first_prog.as_ref() {
                if let Some(h) = trace_threaded_handler_block(
                    &binary,
                    prog.dispatch_site.saturating_sub(0x40),
                    prog,
                    128,
                ) {
                    println!(
                        "  threaded_handler: entry={:#x} op={:?} exit={:?} blocks={} ops={} loads={} stores={} stack={} dispatch={} vm_exit={} alu={:?}",
                        h.entry,
                        h.op_kind,
                        h.exit_site.map(|v| format!("{v:#x}")),
                        h.blocks_traced,
                        h.ops_inspected,
                        h.mem_loads,
                        h.mem_stores,
                        h.native_stack_ops,
                        h.reaches_delta_dispatch,
                        h.is_vm_exit,
                        h.alu_ops,
                    );
                }
                let entry_va = entry_arg.unwrap_or(binary.entry_point);
                match extract_threaded_vm_entry(&binary, entry_va, prog) {
                    Some(t_entry) => {
                        let stream = decode_threaded_delta_stream(
                            &binary,
                            prog,
                            t_entry.vip_start,
                            t_entry.key_start,
                            t_entry.handler_start,
                            64,
                        );
                        println!(
                            "  threaded_entry: stub={:#x} vip={:#x} key={:#x} handler={:#x} saved={} hops={} decoded={} stop={}",
                            t_entry.entry_stub,
                            t_entry.vip_start,
                            t_entry.key_start,
                            t_entry.handler_start,
                            t_entry.entry_registers.len(),
                            t_entry.hops,
                            stream.steps.len(),
                            stream.stop_reason,
                        );
                    }
                    None => println!("  threaded_entry: unresolved from {entry_va:#x}"),
                }
            }
        }
        match analyze_vm_handlers(&binary, &config) {
            Ok(Some(analysis)) => println!(
                "  analysis: handlers={} limitations={:?}",
                analysis.handlers.len(),
                analysis.limitations
            ),
            Ok(None) => println!("  analysis: none"),
            Err(error) => println!("  analysis error: {error}"),
        }
    }
}

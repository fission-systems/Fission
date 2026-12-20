//! Direct-threaded VM dispatch discovery for mutated/obfuscated runtimes
//! (e.g. VMProtect 3.x and CodeVirtualizer) that lack a single global
//! `[base + index*8]` handler table.
//!
//! This module performs bounded, read-only structural discovery only: it
//! follows direct `call`/`jmp` hops from the image entry point using
//! Rust-Sleigh p-code lifting and summarizes the indirect-jump (`FF /4`)
//! distribution inside the target executable section without guessing handler
//! semantics or emitting fake control-flow edges.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::PcodeOpcode;
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::packers::VmRecognitionVerdict;

const MAX_SCAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_SAMPLE_SITES: usize = 32;
const MAX_ADD_JMP_SAMPLES: usize = 16;
const MAX_ADD_JMP_PROBES: usize = 64;
const HOP_DECODE_BYTES: usize = 64;
const RAM_SPACE_ID: u64 = 3;

/// Summary of the lifted delta-transform chain feeding a verified
/// `add target_reg, delta_reg; jmp target_reg` direct-threaded dispatch site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedDeltaInfo {
    /// True when the delta register is sign-extended from 32 bits (`movslq`).
    pub sign_extended_32: bool,
    /// True when a rolling-key stack/memory slot is updated via `xor`/`add`/`sub`
    /// with the delta value before the jump.
    pub updates_key_slot: bool,
    /// Ordered pure transform opcodes observed feeding `delta_reg` before `add`.
    pub transform_ops: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedDispatchSite {
    pub site: u64,
    pub target_reg: String,
    pub delta_reg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_info: Option<VmThreadedDeltaInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmEntryHop {
    pub from: u64,
    pub to: u64,
    pub is_call: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmDispatchShapeCounts {
    pub jmp_reg: usize,
    pub jmp_mem_disp: usize,
    pub jmp_sib_scale8: usize,
    pub total_sites: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedDispatchReport {
    pub entry_point: u64,
    pub entry_chain: Vec<VmEntryHop>,
    pub entry_reached_dispatch_section: bool,
    pub dispatch_section: Option<String>,
    pub counts: VmDispatchShapeCounts,
    pub sample_sites: Vec<u64>,
    /// Verified `add target_reg, delta_reg; jmp target_reg` direct-threaded
    /// dispatch sites confirmed through Rust-Sleigh p-code lifting.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_jmp_sites: Vec<VmThreadedDispatchSite>,
    pub add_jmp_count: usize,
    pub has_relative_threaded_dispatch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

fn is_standard_section(name: &str) -> bool {
    let bare = name.trim().trim_start_matches('.').to_ascii_lowercase();
    let stem = bare.split(['$', '.']).next().unwrap_or(&bare);
    matches!(
        stem,
        "text"
            | "rdata"
            | "data"
            | "pdata"
            | "rsrc"
            | "reloc"
            | "bss"
            | "edata"
            | "idata"
            | "tls"
            | "xdata"
            | "crt"
            | "init"
            | "fini"
            | "plt"
            | "got"
            | "rodata"
    )
}

fn pick_dispatch_section(binary: &LoadedBinary) -> Option<(String, u64, u64, u64)> {
    if let Some(report) = binary.vm_protection.as_ref()
        && let Some(range) = report.virtualized_ranges.first()
        && let Some(sec) = binary.sections.iter().find(|s| {
            s.is_executable && s.virtual_address == range.start && s.name == range.section
        })
    {
        return Some((
            sec.name.clone(),
            sec.virtual_address,
            sec.file_offset,
            sec.file_size,
        ));
    }
    binary
        .sections
        .iter()
        .filter(|s| s.is_executable && s.file_size > 0 && !is_standard_section(&s.name))
        .max_by_key(|s| s.file_size)
        .map(|s| {
            (
                s.name.clone(),
                s.virtual_address,
                s.file_offset,
                s.file_size,
            )
        })
}

fn scan_dispatch_shapes(bytes: &[u8], base_va: u64) -> (VmDispatchShapeCounts, Vec<u64>, Vec<u64>) {
    let mut counts = VmDispatchShapeCounts::default();
    let mut samples = Vec::new();
    let mut add_jmp_candidates = Vec::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let modrm = bytes[i + 1];
        if modrm & 0x38 != 0x20 {
            i += 1;
            continue;
        }
        let mod_bits = modrm >> 6;
        let rm = modrm & 7;
        let va = base_va.wrapping_add(i as u64);
        if mod_bits == 3 {
            counts.jmp_reg += 1;
            // Prefilter for `add r64, r64; jmp r64` (`48/49/4C/4D 01/03 ModRM`).
            if i >= 3
                && matches!(bytes[i - 3], 0x48 | 0x49 | 0x4C | 0x4D)
                && matches!(bytes[i - 2], 0x01 | 0x03)
                && (bytes[i - 1] & 0xC0) == 0xC0
                && add_jmp_candidates.len() < MAX_ADD_JMP_PROBES
            {
                add_jmp_candidates.push(va.wrapping_sub(3));
            }
        } else if rm == 4 && i + 2 < bytes.len() {
            let sib = bytes[i + 2];
            let index = (sib >> 3) & 7;
            let scale = sib >> 6;
            if index != 4 && scale == 3 {
                counts.jmp_sib_scale8 += 1;
            } else {
                counts.jmp_mem_disp += 1;
            }
        } else {
            counts.jmp_mem_disp += 1;
        }
        counts.total_sites += 1;
        if samples.len() < MAX_SAMPLE_SITES {
            samples.push(va);
        }
        i += 2;
    }
    (counts, samples, add_jmp_candidates)
}

fn is_same_reg_slot(vn: &crate::Varnode, delta_key: (u64, u64)) -> bool {
    !vn.is_constant
        && vn.space_id == delta_key.0
        && vn.offset >= delta_key.1
        && vn.offset.saturating_add(u64::from(vn.size)) <= delta_key.1.saturating_add(8)
}

/// Inspect up to `0x38` bytes preceding a verified `add target, delta; jmp target`
/// site using Rust-Sleigh p-code lifting to report the delta transform chain
/// (sign-extension, pure arithmetic/bitwise/shift ops, and rolling-key update).
/// Scans from aligned sub-windows starting before `add_va` so junk bytes do not
/// prevent finding a clean p-code chain.
fn extract_threaded_delta_info(
    binary: &LoadedBinary,
    add_va: u64,
    delta_key: (u64, u64),
) -> Option<VmThreadedDeltaInfo> {
    let mut best: Option<VmThreadedDeltaInfo> = None;
    for back in [0x38u64, 0x2c, 0x20, 0x18, 0x14, 0x10] {
        let Some(start) = add_va.checked_sub(back) else {
            continue;
        };
        if !super::is_executable_addr(binary, start) {
            continue;
        }
        let window_len = (back + 8) as usize;
        let Ok(pcode) = crate::decode_rust_sleigh_pcode(
            binary,
            "vm_delta_probe",
            start,
            window_len,
            256,
            false,
            false,
        ) else {
            continue;
        };
        let mut transform_ops = Vec::new();
        let mut sign_extended_32 = false;
        let mut updates_key_slot = false;
        // Unique temporaries derived from `delta_key` (e.g. `xor [rsp], r10d`
        // computes `tmp = load([rsp]) ^ r10d; store([rsp], tmp)`).
        let mut store_tainted = std::collections::BTreeSet::new();
        let mut saw_add_va = false;

        for block in &pcode.blocks {
            for op in &block.ops {
                if op.address >= add_va {
                    saw_add_va = true;
                    break;
                }
                let out_is_delta = op
                    .output
                    .as_ref()
                    .is_some_and(|out| is_same_reg_slot(out, delta_key));
                let in_uses_delta = op.inputs.iter().any(|v| is_same_reg_slot(v, delta_key));
                let in_uses_tainted = op
                    .inputs
                    .iter()
                    .any(|v| !v.is_constant && store_tainted.contains(&(v.space_id, v.offset)));

                if out_is_delta {
                    match op.opcode {
                        PcodeOpcode::IntSExt if op.inputs.first().is_some_and(|v| v.size == 4) => {
                            sign_extended_32 = true;
                            transform_ops.push("sext4".to_string());
                        }
                        PcodeOpcode::IntXor => transform_ops.push("xor".to_string()),
                        PcodeOpcode::IntAdd => transform_ops.push("add".to_string()),
                        PcodeOpcode::IntSub => transform_ops.push("sub".to_string()),
                        PcodeOpcode::IntNegate => transform_ops.push("not".to_string()),
                        PcodeOpcode::Int2Comp => transform_ops.push("neg".to_string()),
                        PcodeOpcode::IntLeft => transform_ops.push("shl".to_string()),
                        PcodeOpcode::IntRight => transform_ops.push("shr".to_string()),
                        PcodeOpcode::IntOr => transform_ops.push("or".to_string()),
                        PcodeOpcode::IntAnd => transform_ops.push("and".to_string()),
                        _ => {}
                    }
                    continue;
                }
                if op.opcode == PcodeOpcode::Store && op.inputs.len() >= 3 {
                    let val = &op.inputs[2];
                    if is_same_reg_slot(val, delta_key)
                        || (!val.is_constant && store_tainted.contains(&(val.space_id, val.offset)))
                    {
                        updates_key_slot = true;
                    }
                    continue;
                }
                if let Some(out) = &op.output {
                    if out.space_id == 2 && (in_uses_delta || in_uses_tainted) {
                        if matches!(
                            op.opcode,
                            PcodeOpcode::Copy
                                | PcodeOpcode::Cast
                                | PcodeOpcode::IntZExt
                                | PcodeOpcode::SubPiece
                                | PcodeOpcode::IntXor
                                | PcodeOpcode::IntAdd
                                | PcodeOpcode::IntSub
                        ) {
                            store_tainted.insert((out.space_id, out.offset));
                        }
                    } else if out.space_id == delta_key.0
                        && matches!(
                            op.opcode,
                            PcodeOpcode::IntXor | PcodeOpcode::IntAdd | PcodeOpcode::IntSub
                        )
                        && in_uses_delta
                    {
                        updates_key_slot = true;
                    }
                }
            }
            if saw_add_va {
                break;
            }
        }
        if saw_add_va && (!transform_ops.is_empty() || sign_extended_32 || updates_key_slot) {
            let score = transform_ops.len()
                + usize::from(sign_extended_32) * 4
                + usize::from(updates_key_slot) * 2;
            let best_score = best.as_ref().map_or(0, |b| {
                b.transform_ops.len()
                    + usize::from(b.sign_extended_32) * 4
                    + usize::from(b.updates_key_slot) * 2
            });
            if score > best_score {
                best = Some(VmThreadedDeltaInfo {
                    sign_extended_32,
                    updates_key_slot,
                    transform_ops,
                });
            }
        }
    }
    best
}

fn verify_add_jmp_site(
    binary: &LoadedBinary,
    reg_names: &std::collections::HashMap<(u64, u64), String>,
    add_va: u64,
) -> Option<VmThreadedDispatchSite> {
    let pcode =
        crate::decode_rust_sleigh_pcode(binary, "vm_add_jmp_probe", add_va, 8, 24, false, false)
            .ok()?;
    let mut last_add: Option<((u64, u64), (u64, u64))> = None;
    for block in &pcode.blocks {
        for op in &block.ops {
            match op.opcode {
                PcodeOpcode::IntAdd if op.inputs.len() >= 2 => {
                    if let Some(out) = &op.output {
                        let out_k = (out.space_id, out.offset);
                        let a_k = (op.inputs[0].space_id, op.inputs[0].offset);
                        let b_k = (op.inputs[1].space_id, op.inputs[1].offset);
                        if a_k == out_k && reg_names.contains_key(&b_k) {
                            last_add = Some((out_k, b_k));
                        } else if b_k == out_k && reg_names.contains_key(&a_k) {
                            last_add = Some((out_k, a_k));
                        }
                    }
                }
                PcodeOpcode::BranchInd => {
                    let target = op.inputs.first()?;
                    let t_k = (target.space_id, target.offset);
                    let (add_dst, add_delta) = last_add?;
                    if t_k == add_dst {
                        let target_reg = reg_names.get(&add_dst)?.clone();
                        let delta_reg = reg_names.get(&add_delta)?.clone();
                        let delta_info = extract_threaded_delta_info(binary, add_va, add_delta);
                        return Some(VmThreadedDispatchSite {
                            site: add_va.wrapping_add(3),
                            target_reg,
                            delta_reg,
                            delta_info,
                        });
                    }
                    return None;
                }
                _ => {}
            }
        }
    }
    None
}

fn next_direct_hop(binary: &LoadedBinary, addr: u64) -> Option<(u64, bool)> {
    let pcode = crate::decode_rust_sleigh_pcode(
        binary,
        "vm_entry_hop",
        addr,
        HOP_DECODE_BYTES,
        32,
        false,
        false,
    )
    .ok()?;
    for block in &pcode.blocks {
        for op in &block.ops {
            let is_call = match op.opcode {
                PcodeOpcode::Call => true,
                PcodeOpcode::Branch => false,
                PcodeOpcode::BranchInd | PcodeOpcode::CallInd | PcodeOpcode::Return => {
                    return None;
                }
                _ => continue,
            };
            let target = op.inputs.first()?;
            if target.space_id == RAM_SPACE_ID && !target.is_constant && target.offset != addr {
                return Some((target.offset, is_call));
            }
            if target.is_constant
                && target.offset != addr
                && super::is_executable_addr(binary, target.offset)
            {
                return Some((target.offset, is_call));
            }
        }
    }
    None
}

/// Trace the image entry point into any non-standard/virtualized executable
/// section and summarize its indirect-jump (`FF /4`) dispatch distribution.
/// Returns `Ok(None)` when the image has no VM-protection signal.
pub fn discover_threaded_dispatch(
    binary: &LoadedBinary,
    max_hops: usize,
) -> Option<VmThreadedDispatchReport> {
    let report = binary.vm_protection.as_ref()?;
    if report.verdict == VmRecognitionVerdict::NotProtected {
        return None;
    }
    let processor = binary
        .architecture
        .as_ref()
        .map(|arch| arch.processor.as_str())
        .or_else(|| binary.arch_spec.split(':').next());
    if !processor.is_some_and(|name| name.eq_ignore_ascii_case("x86")) {
        return None;
    }

    let max_hops = max_hops.clamp(1, 32);
    let target_sec = pick_dispatch_section(binary);
    let sec_range = target_sec
        .as_ref()
        .map(|(_, va, _, sz)| (*va, va.saturating_add(*sz)));

    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cur = binary.entry_point;
    visited.insert(cur);
    let mut reached = sec_range.is_some_and(|(s, e)| cur >= s && cur < e);

    for _ in 0..max_hops {
        let Some((next, is_call)) = next_direct_hop(binary, cur) else {
            break;
        };
        if !super::is_executable_addr(binary, next) || !visited.insert(next) {
            break;
        }
        chain.push(VmEntryHop {
            from: cur,
            to: next,
            is_call,
        });
        if sec_range.is_some_and(|(s, e)| next >= s && next < e) {
            reached = true;
        }
        cur = next;
    }

    let mut counts = VmDispatchShapeCounts::default();
    let mut sample_sites = Vec::new();
    let mut add_jmp_candidates = Vec::new();
    let mut dispatch_section = None;
    if let Some((name, va, file_off, file_sz)) = target_sec {
        dispatch_section = Some(name);
        let data = binary.data.as_slice();
        if let Ok(start) = usize::try_from(file_off)
            && start < data.len()
        {
            let len = usize::try_from(file_sz)
                .unwrap_or(usize::MAX)
                .min(MAX_SCAN_BYTES)
                .min(data.len() - start);
            let (c, s, cand) = scan_dispatch_shapes(&data[start..start + len], va);
            counts = c;
            sample_sites = s;
            add_jmp_candidates = cand;
        }
    }

    let mut reg_names = std::collections::HashMap::new();
    if let Some(load_spec) = binary.load_spec()
        && let Ok(Some(map)) = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
    {
        for (name, (space, off, size)) in map {
            if size == 8 {
                reg_names
                    .entry((space, off))
                    .or_insert_with(|| name.to_ascii_uppercase());
            }
        }
    }
    let mut add_jmp_sites = Vec::new();
    let mut add_jmp_count = 0usize;
    for cand_va in add_jmp_candidates {
        if let Some(site) = verify_add_jmp_site(binary, &reg_names, cand_va) {
            add_jmp_count += 1;
            if add_jmp_sites.len() < MAX_ADD_JMP_SAMPLES {
                add_jmp_sites.push(site);
            }
        }
    }
    let has_relative_threaded_dispatch = add_jmp_count >= 3;

    let limitations = vec![
        "direct-threaded dispatch discovery verifies `add target, delta; jmp target` sites and reports FF /4 shape counts only; opcode/delta decryption remains future work".to_string(),
        "mutated entry stubs that compute indirect targets or rely on anti-analysis state stop the direct hop trace".to_string(),
    ];

    Some(VmThreadedDispatchReport {
        entry_point: binary.entry_point,
        entry_chain: chain,
        entry_reached_dispatch_section: reached,
        dispatch_section,
        counts,
        sample_sites,
        add_jmp_sites,
        add_jmp_count,
        has_relative_threaded_dispatch,
        limitations,
    })
}

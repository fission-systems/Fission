//! Whole-function raw disassembly -- a single shared primitive for anything
//! that wants "address, bytes, decoded instruction text" per instruction of
//! a function, independent of the P-code/NIR/decompile pipeline.
//!
//! Extracted from `fission-cli`'s `oneshot::disasm`/`oneshot::raw_pcode`
//! (which were `pub(super)`-scoped to that CLI module, so nothing else could
//! call them) so the CLI's `disasm` subcommand and any other caller share
//! `/api/disasm/:session/:addr` handler can share one implementation instead
//! of the CLI reimplementing it and the server not having it at all.

use crate::pipeline::rust_sleigh::RustSleighDecompileConfig;
use crate::pipeline::rust_sleigh::bounds::{clamp_to_available_execution, next_function_distance};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::packed_context::PackedContextOverride;
use fission_sleigh::runtime::{DecodeContract, RuntimeSleighFrontend};
use fission_static::analysis::control_flow_facts::decode_memory_context_for;

/// One decoded instruction, ready for direct GUI/API display.
#[derive(Debug, Clone)]
pub struct InstructionRow {
    pub address: u64,
    /// Space-separated lowercase hex byte pairs, e.g. "48 89 e5".
    pub bytes_hex: String,
    /// Decoded mnemonic + operands, e.g. "mov rbp, rsp".
    pub text: String,
    /// Direct call/branch target, when the instruction has one -- lets a
    /// caller (e.g. the GUI's click-to-navigate) jump there without having
    /// to parse `text`.
    pub target_addr: Option<u64>,
    /// What the addresses in this instruction name, when the loader can say:
    /// an import's symbol, a function's name, the string at that address.
    ///
    /// Computed here rather than by each caller so the CLI listing, the HTTP
    /// API and the GUI all show the same thing.
    pub refers_to: Option<String>,
}

impl From<InstructionRow> for fission_analysis_protocol::DisasmRow {
    fn from(row: InstructionRow) -> Self {
        Self {
            address: row.address,
            bytes_hex: row.bytes_hex,
            text: row.text,
            target_addr: row.target_addr,
            refers_to: row.refers_to,
        }
    }
}

impl From<&InstructionRow> for fission_analysis_protocol::DisasmRow {
    fn from(row: &InstructionRow) -> Self {
        Self {
            address: row.address,
            bytes_hex: row.bytes_hex.clone(),
            text: row.text.clone(),
            target_addr: row.target_addr,
            refers_to: row.refers_to.clone(),
        }
    }
}

/// The decode context for a bare address window, once a Thumb-only image is
/// accounted for. Same reasoning as `thumb_image_context`, exposed for
/// callers that decode a fixed instruction count rather than a whole
/// function.
pub fn decode_context_for_address(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    address: u64,
    from_address: Option<PackedContextOverride>,
) -> Option<PackedContextOverride> {
    fission_static::analysis::decode_context_for_address(binary, frontend, address, from_address)
}

fn runtime_frontend_for_binary(binary: &LoadedBinary) -> Result<RuntimeSleighFrontend, String> {
    let load_spec = binary
        .load_spec()
        .ok_or_else(|| format!("missing Ghidra load spec for '{}'", binary.path))?;
    RuntimeSleighFrontend::new_for_load_spec(load_spec).map_err(|e| e.to_string())
}

/// Disassemble the whole function at `addr` (from its resolved start, not
/// necessarily `addr` itself). Falls back to guessing the function's size
/// from the next-higher known function address when the loader didn't
/// record one (e.g. a function discovered without a symbol-table size).
/// The raw p-code of one function, lifted exactly as `disassemble_function`
/// lifts it.
///
/// Same decode contract, same Thumb-image handling, same memory context -- the
/// two differ only in what they hand back. Anything that wants to reason about
/// the lifted semantics rather than print instructions (DIR's verification
/// path, coverage measurement) needs the function, not the instruction rows.
pub fn raw_pcode_function(
    binary: &LoadedBinary,
    addr: u64,
) -> Result<fission_pcode::PcodeFunction, String> {
    lift_function(binary, addr).map(|lifted| lifted.function)
}

/// What `binary`'s compiler spec states for analyses of raw P-code: the user
/// ops it declares no-ops (an empty/no-effect `<callotherfixup>` body, such
/// as ARM's `setISAMode`) and the register
/// state the calling convention fixes (Fission's `<fission_register_state>`).
/// Register facts are `(SLEIGH register name, mask, value)`.
///
/// The decompiler reads the same declarations into `NirRenderOptions`
/// (`cspec_callother_noops`, `cspec_entry_register_bits`,
/// `cspec_call_return_register_bits`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CspecAnalysisFacts {
    /// User ops with no effect, by name.
    pub noop_userops: Vec<String>,
    /// The register state at function entry.
    pub entry_register_bits: Vec<(String, u64, u64)>,
    /// The register states a call may return in, one per alternative.
    pub call_return_register_bits: Vec<Vec<(String, u64, u64)>>,
}

/// [`CspecAnalysisFacts`] for `binary`; empty when no compiler spec resolves.
#[must_use]
pub fn cspec_analysis_facts(binary: &LoadedBinary) -> CspecAnalysisFacts {
    let Some(load_spec) = binary.load_spec() else {
        return CspecAnalysisFacts::default();
    };
    let language_id = load_spec.pair.language_id.as_str();
    let Some(model) = fission_pcode::midend::cspec::register_model_for_language(language_id) else {
        return CspecAnalysisFacts::default();
    };
    let Some(resolved) = fission_pcode::midend::cspec::loader::load_cspec_for_pair(
        &fission_sleigh::compiler::sleigh_languages_root(),
        language_id,
        load_spec.pair.compiler_spec_id.as_str(),
        &model.to_sla_register_map(),
    ) else {
        return CspecAnalysisFacts::default();
    };
    let bits = |state: &[fission_pcode::midend::cspec::CspecRegisterBits]| {
        state
            .iter()
            .map(|bits| (bits.register.clone(), bits.mask, bits.value))
            .collect::<Vec<_>>()
    };
    CspecAnalysisFacts {
        noop_userops: resolved.callother_noops(),
        entry_register_bits: bits(&resolved.register_state.entry),
        call_return_register_bits: resolved
            .register_state
            .call_return
            .iter()
            .map(|state| bits(state))
            .collect(),
    }
}

/// Compute the bounded `(max_bytes, instruction_limit)` window for `lift_function`.
fn compute_lift_window(
    binary: &LoadedBinary,
    func_start: u64,
    function_size: usize,
) -> (usize, usize) {
    let config = RustSleighDecompileConfig::cli_defaults();
    let max_bytes_limit = config.decode_max_bytes_cap.max(1);
    let fallback_default_bytes = config.default_decode_bytes.max(1).min(max_bytes_limit);
    let max_bytes = if function_size > 0 {
        function_size.min(max_bytes_limit)
    } else {
        next_function_distance(binary, func_start)
            .map(|dist| dist.min(max_bytes_limit))
            .unwrap_or(fallback_default_bytes)
    }
    .max(1);
    let max_bytes = clamp_to_available_execution(binary, func_start, max_bytes).max(1);
    let instruction_limit = config
        .instruction_budget_default
        .max(max_bytes.min(config.instruction_budget_cap.max(1)))
        .max(1)
        .min(config.instruction_budget_cap.max(1));
    (max_bytes, instruction_limit)
}

/// The lift both public entry points share: locate the function, size the
/// decode window, resolve the Thumb-image context, and lift.
fn lift_function(
    binary: &LoadedBinary,
    addr: u64,
) -> Result<fission_sleigh::runtime::DecodedPcodeFunction, String> {
    let func = binary
        .function_at(addr)
        .ok_or_else(|| format!("No function found at address 0x{addr:x}"))?;
    let func_start = func.address;
    let function_size = usize::try_from(func.size).unwrap_or(0);
    let (max_bytes, instruction_limit) = compute_lift_window(binary, func_start, function_size);

    let frontend = runtime_frontend_for_binary(binary)?;
    let address_state = frontend.normalize_low_bit_code_address(func_start);
    let decode_addr = address_state.address;
    let context_override = decode_context_for_address(
        binary,
        &frontend,
        func_start,
        address_state.context_override,
    );
    let bytes = binary
        .view_bytes(decode_addr, max_bytes)
        .ok_or_else(|| format!("unable to read bytes at 0x{decode_addr:x}"))?;
    let mut memory_context = decode_memory_context_for(binary, decode_addr, max_bytes);
    let lift_contract = DecodeContract::decomp_function(instruction_limit);
    let mut result = frontend.lift_raw_pcode_function_with_context_and_memory_context(
        bytes,
        decode_addr,
        lift_contract,
        &memory_context,
        context_override,
    );
    let mut last_good = result.as_ref().ok().cloned();
    let mut discovered_edges: std::collections::BTreeMap<u64, Vec<u64>> = Default::default();
    let little_endian = binary.is_little_endian();
    const MAX_DECODE_ROUNDS: usize = 8;
    for _ in 0..MAX_DECODE_ROUNDS {
        let Ok(lifted) = result.as_ref() else {
            break;
        };
        // Only tables the dispatch block names on its own. A table read with
        // facts from the rest of the CFG holds only for the CFG it was read
        // on, and the decompiler re-checks it on the final one
        // (`confirm_cfg_dependent_dispatches`); this listing has no such
        // check, so it does not wire those edges.
        let discovered: std::collections::BTreeMap<u64, Vec<u64>> =
            fission_sleigh::runtime::resolve_indirect_branch_dispatches(
                &lifted.function,
                decode_addr,
                bytes,
                &memory_context,
                little_endian,
            )
            .into_iter()
            .filter(|(_, dispatch)| !dispatch.depends_on_cfg)
            .map(|(source, dispatch)| (source, dispatch.targets))
            .collect();
        let fresh: Vec<u64> = discovered
            .values()
            .flatten()
            .copied()
            .filter(|target| !memory_context.additional_decode_entries.contains(target))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        for (source, targets) in discovered {
            discovered_edges.entry(source).or_default().extend(targets);
        }
        if fresh.is_empty() {
            break;
        }
        memory_context.additional_decode_entries.extend(fresh);
        let next = frontend.lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            decode_addr,
            lift_contract,
            &memory_context,
            context_override,
        );
        if let Ok(better) = &next {
            last_good = Some(better.clone());
        }
        result = next;
    }
    if !discovered_edges.is_empty() {
        if let Ok(lifted) = &mut result {
            fission_sleigh::runtime::attach_inferred_indirect_edges(
                &mut lifted.function,
                &discovered_edges,
            );
        }
        if let Some(good) = &mut last_good {
            fission_sleigh::runtime::attach_inferred_indirect_edges(
                &mut good.function,
                &discovered_edges,
            );
        }
    }
    let lifted = match result {
        Ok(lifted) => lifted,
        Err(err) => last_good.ok_or_else(|| err.to_string())?,
    };

    Ok(lifted)
}

pub fn disassemble_function(
    binary: &LoadedBinary,
    addr: u64,
) -> Result<Vec<InstructionRow>, String> {
    let lifted = lift_function(binary, addr)?;
    let mut rows = lifted
        .instructions
        .iter()
        .map(|instruction| InstructionRow {
            address: instruction.address,
            bytes_hex: instruction
                .bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            text: instruction.instruction_text(),
            target_addr: instruction.direct_target,
            refers_to: None,
        })
        .collect::<Vec<_>>();
    annotate_rows(binary, &mut rows);
    note_targets_inside_instructions(&mut rows);
    Ok(rows)
}

/// Mark each branch or call whose direct target falls strictly inside another
/// listed instruction.
///
/// The listing follows control flow, so when a conditional jump hops over a
/// junk byte, or an always-true opaque predicate jumps into the middle of the
/// next instruction, both decodings end up in the list: the fall-through one
/// that never runs and the one at the target that does. Printed as two
/// ordinary rows they look like consecutive code; the note says they overlap.
/// The note goes in `refers_to`, after anything the loader already said about
/// the target.
fn note_targets_inside_instructions(rows: &mut [InstructionRow]) {
    let lengths: std::collections::BTreeMap<u64, u64> = rows
        .iter()
        .map(|row| (row.address, (row.bytes_hex.split(' ').count()) as u64))
        .collect();
    for row in rows.iter_mut() {
        let Some(target) = row.target_addr else {
            continue;
        };
        let Some(inside) = instruction_covering(&lengths, target) else {
            continue;
        };
        let note = format!(
            "target 0x{target:x} is inside the instruction at 0x{inside:x} (overlapping code)"
        );
        row.refers_to = Some(match row.refers_to.take() {
            Some(label) => format!("{label}; {note}"),
            None => note,
        });
    }
}

/// The address of a listed instruction that contains `target` strictly inside
/// it (not at its first byte), if any. `lengths` maps address -> byte length.
fn instruction_covering(
    lengths: &std::collections::BTreeMap<u64, u64>,
    target: u64,
) -> Option<u64> {
    let window_start = target.saturating_sub(fission_core::DISASM_MAX_INSTRUCTION_BYTES as u64);
    lengths
        .range(window_start..target)
        .rev()
        .find(|(address, length)| target < address.saturating_add(**length))
        .map(|(address, _)| *address)
}

/// Annotate a whole function's rows, carrying the state a pair needs.
///
/// AArch64 builds an address from two instructions -- `adrp` loads the page,
/// a following `add`/`ldr`/`str` adds the offset -- so neither instruction
/// alone names anything. Annotating row by row saw only the page, which is not
/// an address anyone asked about: of sixty `adrp` in a test binary, four
/// carried a note and none of the instructions that completed them did.
fn annotate_rows(binary: &LoadedBinary, rows: &mut [InstructionRow]) {
    let mut pages: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for row in rows.iter_mut() {
        row.refers_to = annotate(binary, row).or_else(|| {
            adrp_pair_target(&row.text, &pages).and_then(|target| {
                describe_address(binary, target).or_else(|| Some(format!("0x{target:x}")))
            })
        });
        update_adrp_pages(&row.text, &mut pages);
    }
}

/// What the addresses in one instruction refer to, for the comment column.
///
/// A listing that prints `call 0x140002870` and `lea RDX,[0x140004178]` makes
/// the reader look up both by hand, and the second one -- a string -- is
/// usually the line that says what the function is for. Every name here is
/// already in the loader's tables; the listing just never asked.
fn annotate(binary: &LoadedBinary, row: &InstructionRow) -> Option<String> {
    // A branch target is the instruction's subject, so it wins over any
    // address that happens to appear in the operands.
    if let Some(target) = row.target_addr
        && let Some(label) = describe_address(binary, target)
    {
        return Some(label);
    }
    operand_addresses(&row.text)
        .into_iter()
        .filter(|address| Some(*address) != row.target_addr)
        .find_map(|address| describe_address(binary, address))
}

/// Hex literals appearing in an instruction's operand text.
fn operand_addresses(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(found) = text[i..].find("0x") {
        let start = i + found + 2;
        let mut end = start;
        while end < bytes.len() && (bytes[end] as char).is_ascii_hexdigit() {
            end += 1;
        }
        if end > start
            && let Ok(value) = u64::from_str_radix(&text[start..end], 16)
        {
            out.push(value);
        }
        i = end.max(i + found + 2);
    }
    out
}

/// The most specific thing the loader can say about one address.
fn describe_address(binary: &LoadedBinary, address: u64) -> Option<String> {
    if let Some(symbol) = binary.iat_symbols.get(&address) {
        return Some(symbol.clone());
    }
    if let Some(function) = binary.function_at_exact(address)
        && !function.name.is_empty()
    {
        // A call through an import thunk reads like a call through the slot
        // itself: the same `DLL!name` the `iat_symbols` branch above prints.
        if function.is_thunk_like
            && let Some(symbol) = function
                .thunk_target
                .and_then(|slot| binary.iat_symbols.get(&slot))
        {
            return Some(symbol.clone());
        }
        return Some(function.name.clone());
    }
    if let Some(text) = binary.string_map.get(&address) {
        let escaped = text.escape_default().to_string();
        let shown = if escaped.chars().count() > 48 {
            format!("{}...", escaped.chars().take(45).collect::<String>())
        } else {
            escaped
        };
        return Some(format!("\"{shown}\""));
    }
    binary.global_symbols.get(&address).cloned()
}

/// The address an `adrp` page and this instruction's offset add up to.
///
/// Only the forms that really complete an address: `add rd, rn, #imm` and the
/// load/store family's `[rn, #imm]`. `and`/`asr`/`ubfiz` take the same operand
/// shape without meaning an address, and reading them as one invents targets.
fn adrp_pair_target(text: &str, pages: &std::collections::HashMap<String, u64>) -> Option<u64> {
    let mut words = text.split_whitespace();
    let mnemonic = words.next()?;
    let is_memory = matches!(
        mnemonic,
        "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldrsw" | "str" | "strb" | "strh"
    );
    if !is_memory && mnemonic != "add" {
        return None;
    }
    let rest = text[mnemonic.len()..].trim();
    // `add x21, x19, #0x9f0` and `ldr x0, [x0, #0xc18]` both put the base
    // register immediately before the immediate.
    let (base, offset) = rest.rsplit_once(",")?;
    let base = base.rsplit(['[', ',']).next()?.trim().trim_matches(']');
    let page = pages.get(base)?;
    let offset = offset.trim().trim_matches(']').trim_matches('!').trim();
    let offset = offset.strip_prefix('#')?;
    let offset = if let Some(hex) = offset.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        offset.parse::<u64>().ok()?
    };
    page.checked_add(offset)
}

/// Track which registers hold an `adrp` page, and forget ones overwritten.
fn update_adrp_pages(text: &str, pages: &mut std::collections::HashMap<String, u64>) {
    let mut words = text.split_whitespace();
    let Some(mnemonic) = words.next() else {
        return;
    };
    if mnemonic == "adrp" {
        let rest = text[mnemonic.len()..].trim();
        if let Some((register, page)) = rest.split_once(',')
            && let Some(hex) = page.trim().strip_prefix("0x")
            && let Ok(page) = u64::from_str_radix(hex, 16)
        {
            pages.insert(register.trim().to_string(), page);
        }
        return;
    }
    // A store writes memory, not its first operand; everything else here
    // writes it, and whatever it writes is no longer a page.
    if mnemonic.starts_with("str") {
        return;
    }
    if let Some(destination) = text[mnemonic.len()..]
        .trim()
        .split(',')
        .next()
        .map(|word| word.trim().trim_matches('[').trim_matches(']'))
    {
        pages.remove(destination);
    }
}

#[cfg(test)]
mod adrp_pair_tests {
    use super::{adrp_pair_target, update_adrp_pages};
    use std::collections::HashMap;

    fn pages_after(instructions: &[&str]) -> HashMap<String, u64> {
        let mut pages = HashMap::new();
        for text in instructions {
            update_adrp_pages(text, &mut pages);
        }
        pages
    }

    /// AArch64 builds an address from two instructions, so neither alone names
    /// anything: `adrp` carries the page, the next one the offset.
    #[test]
    fn a_page_and_an_offset_make_an_address() {
        let pages = pages_after(&["adrp x19, 0x492000"]);
        assert_eq!(
            adrp_pair_target("add x21, x19, #0x9f0", &pages),
            Some(0x4929f0)
        );
        let pages = pages_after(&["adrp x0, 0x48f000"]);
        assert_eq!(
            adrp_pair_target("ldr x0, [x0, #0xc18]", &pages),
            Some(0x48fc18)
        );
    }

    /// `and`, `asr` and `ubfiz` take the same operand shape without meaning an
    /// address. Reading them as one invents targets -- they were 17 of the 300
    /// instructions a first pass matched.
    #[test]
    fn operand_shape_alone_is_not_an_address() {
        let pages = pages_after(&["adrp x19, 0x492000"]);
        assert_eq!(adrp_pair_target("and x21, x19, #0xff", &pages), None);
        assert_eq!(adrp_pair_target("asr x21, x19, #0x2", &pages), None);
        assert_eq!(
            adrp_pair_target("ubfiz x21, x19, #0x3, #0x20", &pages),
            None
        );
    }

    #[test]
    fn a_register_stops_being_a_page_once_it_is_overwritten() {
        let pages = pages_after(&["adrp x0, 0x48f000", "mov x0, sp"]);
        assert_eq!(adrp_pair_target("ldr x1, [x0, #0x8]", &pages), None);
        // A store writes memory, not its first operand, so the page survives.
        let pages = pages_after(&["adrp x0, 0x48f000", "str x0, [sp, #0x20]"]);
        assert_eq!(
            adrp_pair_target("ldr x1, [x0, #0x8]", &pages),
            Some(0x48f008)
        );
    }

    #[test]
    fn an_architecture_without_adrp_never_pairs() {
        let pages = pages_after(&["mov RBP,RSP", "sub RSP,0x78"]);
        assert!(pages.is_empty());
        assert_eq!(adrp_pair_target("add RAX, RDX, #0x10", &pages), None);
    }

    #[test]
    fn compute_lift_window_decouples_instruction_limit_and_clamps_cross_section_and_thumb() {
        use super::compute_lift_window;
        use fission_core::architecture::{
            BinaryLoadSpec, CompilerSpecId, GhidraLanguageId, LanguageCompilerSpecPair,
        };
        use fission_loader::loader::types::{
            DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo,
        };

        let load_spec = BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0x8000000,
            pair: LanguageCompilerSpecPair {
                language_id: GhidraLanguageId("ARM:LE:32:v8".to_string()),
                compiler_spec_id: CompilerSpecId("default".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        };

        let binary =
            LoadedBinaryBuilder::new("test.elf".to_string(), DataBuffer::Heap(vec![0u8; 0x2000]))
                .load_spec(load_spec)
                .image_base(0x8000000)
                .is_64bit(false)
                .add_section(SectionInfo {
                    name: ".text".to_string(),
                    virtual_address: 0x8000000,
                    virtual_size: 0x100,
                    file_offset: 0,
                    file_size: 0x100,
                    is_executable: true,
                    is_readable: true,
                    is_writable: false,
                })
                // Aligned symbol and Thumb-tagged alias for the same function:
                .add_function(FunctionInfo {
                    name: "thumb_fn_aligned".to_string(),
                    address: 0x8000010,
                    ..Default::default()
                })
                .add_function(FunctionInfo {
                    name: "thumb_fn".to_string(),
                    address: 0x8000011,
                    ..Default::default()
                })
                // Far symbol in another section (1 MB away):
                .add_function(FunctionInfo {
                    name: "far_sym".to_string(),
                    address: 0x8100000,
                    ..Default::default()
                })
                .build()
                .expect("build");

        // 1. Small explicit size (16 bytes) still gets at least instruction_budget_default (512),
        //    not a 16-instruction limit.
        let (small_bytes, small_insts) = compute_lift_window(&binary, 0x8000010, 16);
        assert_eq!(small_bytes, 16);
        assert!(small_insts >= 512);

        // 2. Zero size skips the +1 Thumb alias at 0x8000011 and clamps to the end of `.text`
        //    (0x8000100 - 0x8000010 = 0xf0), never inflating across sections to 0x8100000.
        let (unknown_bytes, unknown_insts) = compute_lift_window(&binary, 0x8000010, 0);
        assert_eq!(unknown_bytes, 0xf0);
        assert!(unknown_insts >= 512 && unknown_insts <= 4096);
    }
}

#[cfg(test)]
mod jump_table_tests {
    use super::disassemble_function;
    use fission_loader::loader::LoadedBinary;
    use std::path::Path;

    /// `fixtures/refuted_switch.s`: `route` has a loop whose table address is
    /// set before the loop -- the dispatch block reads it from a register,
    /// a fact from the rest of the CFG that case 0 then refutes -- and a second
    /// switch whose block loads its own table. The listing has no complete-CFG
    /// check, so it follows only the second table: the first one's case bodies
    /// are reached by nothing else and are not listed.
    #[test]
    fn the_listing_follows_only_tables_their_dispatch_block_names() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("refuted_switch_x86_64.elf");
        let binary = LoadedBinary::from_file(&path)
            .unwrap_or_else(|e| panic!("load committed fixture {}: {e}", path.display()));
        let listed: std::collections::BTreeSet<u64> = disassemble_function(&binary, 0x201150)
            .expect("route disassembles")
            .into_iter()
            .map(|row| row.address)
            .collect();
        for case in [0x2011a6, 0x2011ac, 0x2011b2] {
            assert!(listed.contains(&case), "local case 0x{case:x} not listed");
        }
        for case in [0x201179, 0x201182, 0x201187] {
            assert!(
                !listed.contains(&case),
                "case 0x{case:x} of the register-based table is listed"
            );
        }
    }
}

#[cfg(test)]
mod overlapping_target_tests {
    use super::{InstructionRow, instruction_covering, note_targets_inside_instructions};
    use std::collections::BTreeMap;

    fn row(
        address: u64,
        length: usize,
        target: Option<u64>,
        refers_to: Option<&str>,
    ) -> InstructionRow {
        InstructionRow {
            address,
            bytes_hex: vec!["90"; length].join(" "),
            text: "x".into(),
            target_addr: target,
            refers_to: refers_to.map(str::to_string),
        }
    }

    /// `jz 0x15` at 0x10, then the fall-through `xor` (7 bytes at 0x12) and the
    /// code at the target (0x15) that really runs: both decodings are listed.
    #[test]
    fn a_target_inside_a_listed_instruction_is_noted_even_when_it_is_listed_too() {
        let mut rows = vec![
            row(0x10, 2, Some(0x15), None),
            row(0x12, 7, None, None),
            row(0x15, 3, None, None),
        ];
        note_targets_inside_instructions(&mut rows);
        let note = rows[0].refers_to.as_deref().expect("note");
        assert!(
            note.contains("0x15") && note.contains("0x12") && note.contains("overlapping"),
            "{note}"
        );
        assert!(rows[1].refers_to.is_none() && rows[2].refers_to.is_none());
    }

    #[test]
    fn an_existing_label_is_kept_and_the_note_is_added_after_it() {
        let mut rows = vec![
            row(0x10, 2, Some(0x13), Some("memcpy")),
            row(0x12, 4, None, None),
        ];
        note_targets_inside_instructions(&mut rows);
        let text = rows[0].refers_to.as_deref().unwrap();
        assert!(text.starts_with("memcpy; target 0x13 is inside"), "{text}");
    }

    #[test]
    fn boundaries_and_far_targets_are_not_overlaps() {
        let mut rows = vec![
            row(0x10, 2, Some(0x12), None),
            row(0x12, 7, Some(0x100), None),
            row(0x19, 1, Some(0x19), None),
        ];
        note_targets_inside_instructions(&mut rows);
        assert!(rows.iter().all(|r| r.refers_to.is_none()));
        let lengths: BTreeMap<u64, u64> = [(0x10u64, 2u64)].into();
        assert_eq!(instruction_covering(&lengths, 0x11), Some(0x10));
        assert_eq!(instruction_covering(&lengths, 0x12), None);
        assert_eq!(instruction_covering(&lengths, 0x10), None);
    }
}

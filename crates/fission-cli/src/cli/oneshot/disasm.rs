use fission_core::DISASM_READ_WINDOW;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::{DecodedInstruction, RuntimeSleighFrontend};
use std::io::{self, Write};

/// Thin CLI-side wrapper over the shared `fission_decompiler::disasm`
/// primitive (moved there so more than one caller can
/// share the same implementation instead of the CLI having the only copy).
/// Keeps this module's own `(name, func_start, needs_boundary_detection,
/// Vec<(addr, bytes_hex, text)>)` shape so the text/JSON renderers below
/// didn't need to change.
fn collect_function_instructions(
    binary: &LoadedBinary,
    _data: &[u8],
    addr: u64,
) -> io::Result<(String, u64, bool, Vec<(u64, String, String, String)>)> {
    let func = binary.function_at(addr).ok_or_else(|| {
        // A typed error, so the contract reports `function_not_found`: an
        // `ErrorKind::NotFound` alone read as a missing input path.
        io::Error::new(
            io::ErrorKind::InvalidInput,
            crate::cli::contract::FunctionNotFoundAt(addr),
        )
    })?;
    let func_start = func.address;
    let needs_boundary_detection = func.size == 0;

    let rows =
        fission_decompiler::disasm::disassemble_function(binary, addr).map_err(to_io_error)?;
    let instructions = rows
        .into_iter()
        .map(|row| {
            (
                row.address,
                row.bytes_hex,
                row.text,
                row.refers_to.unwrap_or_default(),
            )
        })
        .collect();

    Ok((
        func.display_name().into_owned(),
        func_start,
        needs_boundary_detection,
        instructions,
    ))
}

pub(super) fn render_function_disassembly_text(
    binary: &LoadedBinary,
    data: &[u8],
    addr: u64,
) -> io::Result<String> {
    let (name, func_start, needs_boundary_detection, instructions) =
        collect_function_instructions(binary, data, addr)?;

    let mut out = String::new();
    if needs_boundary_detection {
        out.push_str(&format!(
            "Function: {} at 0x{:x} (size: auto-detected)\n",
            name, func_start
        ));
    } else {
        let size = binary.function_at(addr).map(|f| f.size).unwrap_or_default();
        out.push_str(&format!(
            "Function: {} at 0x{:x} (size: {} bytes)\n",
            name, func_start, size
        ));
    }
    out.push_str(&format!("{:>18}  {:24}  Instruction\n", "Address", "Bytes"));
    out.push_str(&format!("{:─<70}\n", ""));
    for (ip, bytes, mnemonic, note) in &instructions {
        if note.is_empty() {
            out.push_str(&format!("  0x{:012x}  {:24}  {}\n", ip, bytes, mnemonic));
        } else {
            out.push_str(&format!(
                "  0x{:012x}  {:24}  {:<34}  ; {}\n",
                ip, bytes, mnemonic, note
            ));
        }
    }
    out.push_str(&format!("\nTotal instructions: {}\n", instructions.len()));
    Ok(out)
}

/// Decode up to `count` instructions at `addr`: `(address, bytes, text)`.
/// An address outside the image is an `InvalidInput` error whose message is
/// what the CLI reports.
fn decode_at_address(
    binary: &LoadedBinary,
    data: &[u8],
    addr: u64,
    count: usize,
) -> io::Result<Vec<(u64, String, String)>> {
    let frontend = runtime_frontend_for_binary(binary)?;
    let address_state = frontend.normalize_low_bit_code_address(addr);
    let decode_addr = address_state.address;

    // Find the section containing this address
    let section = binary.section_containing_for_execution(decode_addr);

    let (bytes, base) = if let Some(sec) = section {
        let offset_u64 = decode_addr.checked_sub(sec.virtual_address);
        let file_offset = offset_u64
            .and_then(|offset| sec.file_offset.checked_add(offset))
            .and_then(|file_offset| usize::try_from(file_offset).ok());
        let slice = match (offset_u64, file_offset) {
            (Some(offset), Some(file_offset)) if file_offset <= data.len() => {
                let remaining =
                    usize::try_from(sec.virtual_size.saturating_sub(offset)).unwrap_or(usize::MAX);
                let len = remaining
                    .min(DISASM_READ_WINDOW)
                    .min(data.len() - file_offset);
                file_offset
                    .checked_add(len)
                    .and_then(|end| data.get(file_offset..end))
            }
            _ => None,
        };

        if let Some(bytes) = slice {
            (bytes, decode_addr)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Address 0x{decode_addr:x} is outside file bounds"),
            ));
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Address 0x{decode_addr:x} not in any section"),
        ));
    };

    let context_override = fission_decompiler::disasm::decode_context_for_address(
        binary,
        &frontend,
        addr,
        address_state.context_override,
    );
    Ok(frontend
        .decode_window_with_context_override(bytes, base, count, context_override)
        .map_err(to_io_error)?
        .into_iter()
        .map(|instr| {
            (
                instr.address,
                format_instruction_bytes(&instr),
                instr.instruction_text(),
            )
        })
        .collect())
}

/// The `disasm --addr --json` payload: one row per decoded instruction.
pub(crate) fn disasm_value(
    binary: &LoadedBinary,
    data: &[u8],
    addr: u64,
    count: usize,
) -> io::Result<serde_json::Value> {
    let instructions = decode_at_address(binary, data, addr, count)?;
    Ok(disasm_rows_value(binary, &instructions))
}

fn disasm_rows_value(
    binary: &LoadedBinary,
    instructions: &[(u64, String, String)],
) -> serde_json::Value {
    serde_json::Value::Array(
        instructions
            .iter()
            .map(|(ip, bytes, mnemonic)| {
                let mut row = serde_json::json!({
                    "address": format!("0x{:x}", ip),
                    "bytes": bytes,
                    "instruction": mnemonic,
                });
                if let Some(source) = source_line(binary, *ip) {
                    row["source"] = source;
                }
                row
            })
            .collect(),
    )
}

pub(super) fn disassemble(
    binary: &LoadedBinary,
    data: &[u8],
    addr: u64,
    count: usize,
    json: bool,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let instructions = match decode_at_address(binary, data, addr, count) {
        Ok(instructions) => instructions,
        Err(err) if err.kind() == io::ErrorKind::InvalidInput => {
            let message = err.to_string();
            if json {
                let _ = writeln!(stdout, "{}", serde_json::json!({ "error": message }));
            } else {
                eprintln!("Error: {message}");
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };

    if json {
        let instr_json = disasm_rows_value(binary, &instructions);
        let json_output = serde_json::to_string_pretty(&instr_json).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {}", e),
            )
        })?;
        writeln!(stdout, "{}", json_output)?;
    } else {
        writeln!(stdout, "Disassembly at 0x{:x}:", addr)?;
        writeln!(stdout, "{:>18}  {:24}  Instruction", "Address", "Bytes")?;
        writeln!(stdout, "{:─<70}", "")?;
        for (ip, bytes, mnemonic) in &instructions {
            writeln!(stdout, "  0x{:012x}  {:24}  {}", ip, bytes, mnemonic)?;
        }
    }
    Ok(())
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

fn format_instruction_bytes(instruction: &DecodedInstruction) -> String {
    instruction
        .bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Disassemble entire function at given address (function boundaries)
pub(super) fn disassemble_function(
    binary: &LoadedBinary,
    data: &[u8],
    addr: u64,
    json: bool,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();

    let (name, func_start, needs_boundary_detection, instructions) =
        collect_function_instructions(binary, data, addr)?;

    if json {
        let size_bytes = if needs_boundary_detection {
            None
        } else {
            binary.function_at(addr).map(|f| f.size)
        };
        let name_is_generic = binary
            .function_at(addr)
            .is_some_and(|f| f.name_is_generic());
        let result = serde_json::json!({
            "function": function_json(&name, name_is_generic, func_start, size_bytes),
            "instructions": instructions
                .iter()
                .map(|(ip, bytes, mnemonic, note)| {
                    let mut row = serde_json::json!({
                        "address": format!("0x{:x}", ip),
                        "bytes": bytes,
                        "instruction": mnemonic,
                    });
                    if !note.is_empty() {
                        row["refers_to"] = serde_json::json!(note);
                    }
                    if let Some(source) = source_line(binary, *ip) {
                        row["source"] = source;
                    }
                    row
                })
                .collect::<Vec<_>>(),
        });
        let json_output = serde_json::to_string_pretty(&result).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {}", e),
            )
        })?;
        writeln!(stdout, "{}", json_output)?;
    } else {
        write!(
            stdout,
            "{}",
            render_function_disassembly_text(binary, data, addr)?
        )?;
    }
    Ok(())
}

/// The `function` object of `disasm --function --json`.
///
/// `name_is_generic` says the name was made from the address
/// (`FunctionInfo::name_is_generic`), not read from a symbol.
///
/// `size_bytes` is the recorded extent, or `null` when the loader recorded
/// none; `size_unknown_reason` says why it is `null` and is `null` itself
/// otherwise. `size` is the v1 field, kept as it was for existing readers: the
/// same number as a decimal string, or prose when there is no number.
fn function_json(
    name: &str,
    name_is_generic: bool,
    address: u64,
    size_bytes: Option<u64>,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "name_is_generic": name_is_generic,
        "address": format!("0x{address:x}"),
        "size": match size_bytes {
            Some(size) => size.to_string(),
            None => "unknown (stopped at RET)".to_string(),
        },
        "size_bytes": size_bytes,
        "size_unknown_reason": size_bytes.is_none().then_some(SIZE_NOT_RECORDED),
    })
}

/// `size_unknown_reason` of a function whose extent no loader or discovery
/// pass recorded; its disassembly runs to the first return instead.
const SIZE_NOT_RECORDED: &str = "not_recorded";

/// Convert disassembled instruction tuples into canonical `DisasmResponse`.
pub fn to_disasm_response(
    instructions: &[(u64, String, String, String)],
) -> fission_analysis_protocol::DisasmResponse {
    let rows = instructions
        .iter()
        .map(
            |(ip, bytes, text, note)| fission_analysis_protocol::DisasmRow {
                address: *ip,
                bytes_hex: bytes.clone(),
                text: text.clone(),
                target_addr: None,
                refers_to: if note.is_empty() {
                    None
                } else {
                    Some(note.clone())
                },
            },
        )
        .collect();
    fission_analysis_protocol::DisasmResponse { rows }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{BinaryLoadSpec, DataBuffer, LoadedBinaryBuilder, SectionInfo};

    #[test]
    fn function_size_is_a_number_or_null_with_a_reason() {
        let known = function_json("sel_zero", false, 0x103dc, Some(12));
        assert_eq!(known["size_bytes"], 12);
        assert!(known["size_unknown_reason"].is_null());
        assert_eq!(known["size"], "12");

        let unknown = function_json("_start", false, 0x1001514, None);
        assert!(unknown["size_bytes"].is_null());
        assert_eq!(unknown["size_unknown_reason"], SIZE_NOT_RECORDED);
        assert_eq!(unknown["size"], "unknown (stopped at RET)");
    }

    #[test]
    fn disassemble_unmapped_address_returns_error_without_exit() {
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0x90; 16]))
            .format("ELF")
            .image_base(0x1000)
            .load_spec(BinaryLoadSpec::new(
                "ELF",
                0x1000,
                "x86:LE:64:default",
                "gcc",
                "synthetic-test",
            ))
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 16,
                file_offset: 0,
                file_size: 16,
                is_readable: true,
                is_writable: false,
                is_executable: true,
            })
            .build()
            .expect("build fixture");

        let err = disassemble(&binary, binary.data.as_slice(), 0x9999, 10, true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not in any section"));
    }

    #[test]
    fn disassemble_overflowing_section_file_offset_returns_invalid_input() {
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0x90; 16]))
            .format("ELF")
            .image_base(0x1000)
            .load_spec(BinaryLoadSpec::new(
                "ELF",
                0x1000,
                "x86:LE:64:default",
                "gcc",
                "synthetic-test",
            ))
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x20,
                file_offset: u64::MAX - 4,
                file_size: 0x20,
                is_readable: true,
                is_writable: false,
                is_executable: true,
            })
            .build()
            .expect("build fixture");

        let err = disassemble(&binary, binary.data.as_slice(), 0x1008, 10, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("outside file bounds"));
    }
}

/// The DWARF line-table row covering `address`, if the binary has one. A row
/// with line 0 is a marker for code with no source line, so it is not one.
pub(crate) fn source_line(
    binary: &fission_loader::loader::LoadedBinary,
    address: u64,
) -> Option<serde_json::Value> {
    binary
        .line_for_address(address)
        .filter(|row| row.line > 0)
        .map(|row| serde_json::json!({ "file": row.file, "line": row.line }))
}

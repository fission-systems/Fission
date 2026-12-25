use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;
use std::collections::{BTreeMap, HashMap};

const WASM_MAGIC: [u8; 4] = *b"\0asm";
const WASM_CORE_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

const CODE_BASE: u64 = 0x8000_0000;
const TABLE_BASE: u64 = 0x9000_0000;
const JTAB_BASE: u64 = 0xa000_0000;
const GLOBAL_BASE: u64 = 0xd000_0000;

const RECORD_BYTES: usize = 16;
const MAX_ARGS: usize = 1024;
const MAX_LOCALS: usize = 8192;
const MAX_STACK: usize = 1024;
const MAX_MEMORY_MATERIALIZED_BYTES: u64 = 16 * 1024 * 1024;
/// `.table` is materialized like `.memory`: an element offset is any u32,
/// so a few bytes of input can name millions of slots.
const MAX_TABLE_MATERIALIZED_BYTES: u64 = 16 * 1024 * 1024;
/// Lowered `.text` may hold at most this many bytes per input byte (four
/// records), with `MAX_TEXT_FLOOR_BYTES` as the floor, and never more than
/// its region. A branch to a loop with parameters emits a move per
/// parameter, so one input byte can otherwise lower to kilobytes.
const MAX_TEXT_BYTES_PER_INPUT_BYTE: usize = 64;
const MAX_TEXT_FLOOR_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_LINEAR_MEMORY_FLOOR: u64 = 256 * 1024;

// Wasm.slaspec synthetic lowering opcodes (0xff00..0xff09) + core opcodes.
const OP_UNREACHABLE: u16 = 0x0000;
const OP_BR: u16 = 0x000c;
const OP_BR_IF: u16 = 0x000d;
const OP_RETURN: u16 = 0x000f;
const OP_CALL: u16 = 0x0010;
const OP_CALL_INDIRECT: u16 = 0x0011;
const OP_SELECT: u16 = 0x001b;
const OP_LOCAL_GET: u16 = 0x0020;
const OP_LOCAL_SET: u16 = 0x0021;
const OP_LOCAL_TEE: u16 = 0x0022;
const OP_GLOBAL_GET: u16 = 0x0023;
const OP_GLOBAL_SET: u16 = 0x0024;
const OP_MEMORY_SIZE: u16 = 0x003f;
const OP_MEMORY_GROW: u16 = 0x0040;
const OP_I32_CONST: u16 = 0x0041;
const OP_I64_CONST: u16 = 0x0042;
const OP_F32_CONST: u16 = 0x0043;
const OP_F64_CONST: u16 = 0x0044;
const OP_MEMORY_COPY: u16 = 0xfc0a;
const OP_MEMORY_FILL: u16 = 0xfc0b;
const OP_PARAM: u16 = 0xff00;
const OP_ZERO: u16 = 0xff01;
const OP_ARG: u16 = 0xff02;
const OP_RESULT: u16 = 0xff03;
const OP_RETVAL: u16 = 0xff04;
const OP_MOVE: u16 = 0xff05;
const OP_BR_UNLESS: u16 = 0xff06;
const OP_BR_TABLE_DEFAULT: u16 = 0xff07;
const OP_BR_TABLE: u16 = 0xff08;
const OP_UNSUPPORTED: u16 = 0xff09;

pub struct WasmLoader;

impl WasmLoader {
    /// Returns `true` only for core WebAssembly version 1 modules (`\0asm\x01\0\0\0`).
    /// Component-model binaries carry a layer field (`bytes[6..8] == [1, 0]`) and
    /// are containers of core modules (`ContainerFormat::WasmComponent`).
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.len() >= 8 && bytes[..4] == WASM_MAGIC && bytes[4..8] == WASM_CORE_VERSION
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if !Self::looks_like(bytes) {
            return Err(err!(loader, "MalformedHeader: not a core Wasm v1 module"));
        }

        let module = parse_module(bytes)?;
        lower_module(&module, bytes.len(), path)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum ValType {
    I32 = 0,
    I64 = 1,
    F32 = 2,
    F64 = 3,
}

impl ValType {
    fn from_wasm_byte(byte: u8) -> std::result::Result<Self, String> {
        match byte {
            0x7f => Ok(Self::I32),
            0x7e => Ok(Self::I64),
            0x7d => Ok(Self::F32),
            0x7c => Ok(Self::F64),
            other => Err(format!("unsupported value type 0x{other:02x}")),
        }
    }

    fn size_bytes(self) -> usize {
        match self {
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
        }
    }
}

#[derive(Clone, Debug)]
struct FuncType {
    params: Vec<ValType>,
    results: Vec<ValType>,
}

#[derive(Clone, Debug)]
struct ImportedFunc {
    type_idx: u32,
    name: String,
}

#[derive(Clone, Debug)]
struct GlobalEntry {
    ty: ValType,
    init_bits: u64,
    is_stack_pointer: bool,
}

#[derive(Clone, Debug)]
struct ElemSegment {
    table_idx: u32,
    offset: u32,
    func_indices: Vec<u32>,
}

#[derive(Clone, Debug)]
struct CodeBody<'a> {
    locals: Vec<(u32, ValType)>,
    expr: &'a [u8],
}

#[derive(Clone, Debug)]
struct DataSegment<'a> {
    offset: u32,
    bytes: &'a [u8],
}

struct ParsedModule<'a> {
    types: Vec<FuncType>,
    imported_funcs: Vec<ImportedFunc>,
    defined_func_types: Vec<u32>,
    table_count: u32,
    memory_initial_pages: Option<u64>,
    globals: Vec<GlobalEntry>,
    func_exports: HashMap<u32, String>,
    export_start_candidate: Option<u32>,
    start_func: Option<u32>,
    elems: Vec<ElemSegment>,
    codes: Vec<CodeBody<'a>>,
    data_segments: Vec<DataSegment<'a>>,
    func_names: HashMap<u32, String>,
    global_names: HashMap<u32, String>,
}

impl<'a> ParsedModule<'a> {
    fn func_sig(&self, func_idx: u32) -> std::result::Result<&FuncType, String> {
        let imported = self.imported_funcs.len() as u32;
        let type_idx = if func_idx < imported {
            self.imported_funcs[func_idx as usize].type_idx
        } else {
            let def_idx = (func_idx - imported) as usize;
            *self
                .defined_func_types
                .get(def_idx)
                .ok_or_else(|| format!("out-of-range function index {func_idx}"))?
        };
        self.types
            .get(type_idx as usize)
            .ok_or_else(|| format!("out-of-range type index {type_idx}"))
    }

    fn func_name(&self, func_idx: u32) -> String {
        if let Some(name) = self.func_exports.get(&func_idx) {
            return name.clone();
        }
        if let Some(name) = self.func_names.get(&func_idx) {
            return name.clone();
        }
        let imported = self.imported_funcs.len() as u32;
        if func_idx < imported {
            return self.imported_funcs[func_idx as usize].name.clone();
        }
        format!("wasm_func_{func_idx}")
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> std::result::Result<u8, String> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "unexpected EOF reading byte".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> std::result::Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "byte slice length overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "unexpected EOF reading slice".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32_leb(&mut self) -> std::result::Result<u32, String> {
        let mut out: u32 = 0;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.read_u8()?;
            out |= u32::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err("overlong u32 LEB128".to_string())
    }

    /// A vector length from the file, refused when its items, at
    /// `min_item_bytes` each, cannot fit in the bytes that remain. Callers
    /// allocate from it, so a count is never trusted beyond the input.
    fn read_count(&mut self, min_item_bytes: usize) -> std::result::Result<u32, String> {
        let n = self.read_u32_leb()?;
        let need = (n as usize).saturating_mul(min_item_bytes.max(1));
        if need > self.remaining() {
            return Err(format!(
                "vector of {n} items exceeds the {} bytes that remain",
                self.remaining()
            ));
        }
        Ok(n)
    }

    fn read_i32_leb(&mut self) -> std::result::Result<i32, String> {
        let mut out: u32 = 0;
        let mut shift = 0u32;
        let mut byte = 0u8;
        for _ in 0..5 {
            byte = self.read_u8()?;
            out |= u32::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        if byte & 0x80 != 0 {
            return Err("overlong i32 LEB128".to_string());
        }
        if shift < 32 && (byte & 0x40) != 0 {
            out |= !0u32 << shift;
        }
        Ok(out as i32)
    }

    fn read_i64_leb(&mut self) -> std::result::Result<i64, String> {
        let mut out: u64 = 0;
        let mut shift = 0u32;
        let mut byte = 0u8;
        for _ in 0..10 {
            byte = self.read_u8()?;
            out |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        if byte & 0x80 != 0 {
            return Err("overlong i64 LEB128".to_string());
        }
        if shift < 64 && (byte & 0x40) != 0 {
            out |= !0u64 << shift;
        }
        Ok(out as i64)
    }

    fn read_s33_leb(&mut self) -> std::result::Result<i64, String> {
        self.read_i64_leb()
    }

    fn read_name(&mut self) -> std::result::Result<String, String> {
        let len = self.read_u32_leb()? as usize;
        let slice = self.read_bytes(len)?;
        std::str::from_utf8(slice)
            .map(ToOwned::to_owned)
            .map_err(|e| format!("invalid UTF-8 name: {e}"))
    }
}

fn read_limits_initial(c: &mut Cursor<'_>) -> std::result::Result<u32, String> {
    let flags = c.read_u8()?;
    let initial = c.read_u32_leb()?;
    if flags & 0x01 != 0 {
        let _max = c.read_u32_leb()?;
    }
    Ok(initial)
}

fn eval_const_init_expr(c: &mut Cursor<'_>) -> std::result::Result<Option<u64>, String> {
    let mut val: Option<u64> = None;
    loop {
        let op = c.read_u8()?;
        match op {
            0x0b => return Ok(val),
            0x41 => val = Some(c.read_i32_leb()? as u32 as u64),
            0x42 => val = Some(c.read_i64_leb()? as u64),
            0x43 => {
                let raw = c.read_bytes(4)?;
                val = Some(u64::from(u32::from_le_bytes(raw.try_into().unwrap())));
            }
            0x44 => {
                let raw = c.read_bytes(8)?;
                val = Some(u64::from_le_bytes(raw.try_into().unwrap()));
            }
            0x23 => {
                let _global_idx = c.read_u32_leb()?;
                val = None;
            }
            0xd0 => {
                let _heap_type = c.read_i32_leb()?;
                val = Some(0);
            }
            0xd2 => {
                let func_idx = c.read_u32_leb()?;
                val = Some(u64::from(func_idx));
            }
            other => {
                return Err(format!("unsupported const expr opcode 0x{other:02x}"));
            }
        }
    }
}

fn skip_ref_type(c: &mut Cursor<'_>) -> std::result::Result<(), String> {
    let b = c.read_u8()?;
    match b {
        0x70 | 0x6f => Ok(()),
        0x63 | 0x64 => {
            let _ = c.read_s33_leb()?;
            Ok(())
        }
        other => Err(format!("unsupported reftype 0x{other:02x}")),
    }
}

fn skip_table_type(c: &mut Cursor<'_>) -> std::result::Result<(), String> {
    skip_ref_type(c)?;
    let _ = read_limits_initial(c)?;
    Ok(())
}

fn parse_module<'a>(bytes: &'a [u8]) -> Result<ParsedModule<'a>> {
    let mut c = Cursor::new(&bytes[8..]);
    let mut module = ParsedModule {
        types: Vec::new(),
        imported_funcs: Vec::new(),
        defined_func_types: Vec::new(),
        table_count: 0,
        memory_initial_pages: None,
        globals: Vec::new(),
        func_exports: HashMap::new(),
        export_start_candidate: None,
        start_func: None,
        elems: Vec::new(),
        codes: Vec::new(),
        data_segments: Vec::new(),
        func_names: HashMap::new(),
        global_names: HashMap::new(),
    };

    while c.remaining() > 0 {
        let sec_id = c
            .read_u8()
            .map_err(|e| err!(loader, "MalformedHeader: Wasm section id: {e}"))?;
        let sec_len = c
            .read_u32_leb()
            .map_err(|e| err!(loader, "MalformedHeader: Wasm section length: {e}"))?
            as usize;
        let payload = c.read_bytes(sec_len).map_err(|e| {
            err!(
                loader,
                "MalformedHeader: Wasm section {sec_id} truncated: {e}"
            )
        })?;
        let mut sc = Cursor::new(payload);
        parse_section(sec_id, &mut sc, &mut module)
            .map_err(|e| err!(loader, "MalformedHeader: Wasm section {sec_id}: {e}"))?;
    }

    if module.defined_func_types.len() != module.codes.len() {
        return Err(err!(
            loader,
            "MalformedHeader: Wasm function count ({}) does not match code section count ({})",
            module.defined_func_types.len(),
            module.codes.len()
        ));
    }

    for (idx, name) in &module.global_names {
        if name == "__stack_pointer"
            && let Some(g) = module.globals.get_mut(*idx as usize)
        {
            g.is_stack_pointer = true;
        }
    }

    Ok(module)
}

fn parse_section<'a>(
    sec_id: u8,
    sc: &mut Cursor<'a>,
    module: &mut ParsedModule<'a>,
) -> std::result::Result<(), String> {
    match sec_id {
        0 => {
            let name = sc.read_name()?;
            if name == "name" {
                parse_name_section(sc, module)?;
            }
        }
        1 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                let tag = sc.read_u8()?;
                if tag != 0x60 {
                    return Err(format!("expected functype 0x60, got 0x{tag:02x}"));
                }
                let p_count = sc.read_count(1)?;
                let mut params = Vec::with_capacity(p_count as usize);
                for _ in 0..p_count {
                    params.push(ValType::from_wasm_byte(sc.read_u8()?)?);
                }
                let r_count = sc.read_count(1)?;
                let mut results = Vec::with_capacity(r_count as usize);
                for _ in 0..r_count {
                    results.push(ValType::from_wasm_byte(sc.read_u8()?)?);
                }
                module.types.push(FuncType { params, results });
            }
        }
        2 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                let mod_name = sc.read_name()?;
                let field_name = sc.read_name()?;
                let kind = sc.read_u8()?;
                match kind {
                    0x00 => {
                        let type_idx = sc.read_u32_leb()?;
                        module.imported_funcs.push(ImportedFunc {
                            type_idx,
                            name: format!("{mod_name}::{field_name}"),
                        });
                    }
                    0x01 => {
                        skip_table_type(sc)?;
                        module.table_count += 1;
                    }
                    0x02 => {
                        let pages = read_limits_initial(sc)?;
                        module.memory_initial_pages.get_or_insert(u64::from(pages));
                    }
                    0x03 => {
                        let ty = ValType::from_wasm_byte(sc.read_u8()?)?;
                        let _mutability = sc.read_u8()?;
                        module.globals.push(GlobalEntry {
                            ty,
                            init_bits: 0,
                            is_stack_pointer: field_name == "__stack_pointer",
                        });
                    }
                    other => return Err(format!("unsupported import kind 0x{other:02x}")),
                }
            }
        }
        3 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                module.defined_func_types.push(sc.read_u32_leb()?);
            }
        }
        4 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                skip_table_type(sc)?;
                module.table_count += 1;
            }
        }
        5 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                let pages = read_limits_initial(sc)?;
                module.memory_initial_pages.get_or_insert(u64::from(pages));
            }
        }
        6 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                let ty = ValType::from_wasm_byte(sc.read_u8()?)?;
                let _mutability = sc.read_u8()?;
                let init_bits = eval_const_init_expr(sc)?.unwrap_or(0);
                module.globals.push(GlobalEntry {
                    ty,
                    init_bits,
                    is_stack_pointer: false,
                });
            }
        }
        7 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                let name = sc.read_name()?;
                let kind = sc.read_u8()?;
                let idx = sc.read_u32_leb()?;
                match kind {
                    0x00 => {
                        if matches!(name.as_str(), "_start" | "main")
                            && (module.export_start_candidate.is_none() || name == "_start")
                        {
                            module.export_start_candidate = Some(idx);
                        }
                        module.func_exports.entry(idx).or_insert(name);
                    }
                    0x03 => {
                        if name == "__stack_pointer"
                            && let Some(g) = module.globals.get_mut(idx as usize)
                        {
                            g.is_stack_pointer = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        8 => {
            module.start_func = Some(sc.read_u32_leb()?);
        }
        9 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                let flags = sc.read_u32_leb()?;
                match flags {
                    0 => {
                        let offset = eval_const_init_expr(sc)?.unwrap_or(0) as u32;
                        let n = sc.read_count(1)?;
                        let mut func_indices = Vec::with_capacity(n as usize);
                        for _ in 0..n {
                            func_indices.push(sc.read_u32_leb()?);
                        }
                        module.elems.push(ElemSegment {
                            table_idx: 0,
                            offset,
                            func_indices,
                        });
                    }
                    2 => {
                        let table_idx = sc.read_u32_leb()?;
                        let offset = eval_const_init_expr(sc)?.unwrap_or(0) as u32;
                        let _elemkind = sc.read_u8()?;
                        let n = sc.read_count(1)?;
                        let mut func_indices = Vec::with_capacity(n as usize);
                        for _ in 0..n {
                            func_indices.push(sc.read_u32_leb()?);
                        }
                        module.elems.push(ElemSegment {
                            table_idx,
                            offset,
                            func_indices,
                        });
                    }
                    1 | 3 | 5 | 7 => {
                        // Passive or declarative segments do not initialize the active call table.
                        if flags & 0x03 != 0 {
                            let _kind_or_type = if flags & 0x04 != 0 {
                                skip_ref_type(sc)?;
                                0
                            } else {
                                sc.read_u8()?
                            };
                        }
                        let n = sc.read_u32_leb()?;
                        for _ in 0..n {
                            if flags & 0x04 != 0 {
                                let _ = eval_const_init_expr(sc)?;
                            } else {
                                let _ = sc.read_u32_leb()?;
                            }
                        }
                    }
                    4 | 6 => {
                        let table_idx = if flags == 6 { sc.read_u32_leb()? } else { 0 };
                        let offset = eval_const_init_expr(sc)?.unwrap_or(0) as u32;
                        if flags == 6 {
                            skip_ref_type(sc)?;
                        }
                        let n = sc.read_count(1)?;
                        let mut func_indices = Vec::with_capacity(n as usize);
                        for _ in 0..n {
                            if let Some(fidx) = eval_const_init_expr(sc)? {
                                func_indices.push(fidx as u32);
                            }
                        }
                        module.elems.push(ElemSegment {
                            table_idx,
                            offset,
                            func_indices,
                        });
                    }
                    other => return Err(format!("unsupported element segment flags {other}")),
                }
            }
        }
        10 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                let body_len = sc.read_u32_leb()? as usize;
                let body_bytes = sc.read_bytes(body_len)?;
                let mut bc = Cursor::new(body_bytes);
                // Each declaration is a count and a value type: two bytes at least.
                let decl_count = bc.read_count(2)?;
                let mut locals = Vec::with_capacity(decl_count as usize);
                for _ in 0..decl_count {
                    let rep = bc.read_u32_leb()?;
                    let ty = ValType::from_wasm_byte(bc.read_u8()?)?;
                    locals.push((rep, ty));
                }
                let expr = bc.read_bytes(bc.remaining())?;
                module.codes.push(CodeBody { locals, expr });
            }
        }
        11 => {
            let count = sc.read_u32_leb()?;
            for _ in 0..count {
                let mode = sc.read_u32_leb()?;
                match mode {
                    0 => {
                        let offset = eval_const_init_expr(sc)?.unwrap_or(0) as u32;
                        let len = sc.read_u32_leb()? as usize;
                        let bytes = sc.read_bytes(len)?;
                        module.data_segments.push(DataSegment { offset, bytes });
                    }
                    1 => {
                        let len = sc.read_u32_leb()? as usize;
                        let _ = sc.read_bytes(len)?;
                    }
                    2 => {
                        let _mem_idx = sc.read_u32_leb()?;
                        let offset = eval_const_init_expr(sc)?.unwrap_or(0) as u32;
                        let len = sc.read_u32_leb()? as usize;
                        let bytes = sc.read_bytes(len)?;
                        module.data_segments.push(DataSegment { offset, bytes });
                    }
                    other => return Err(format!("unsupported data segment mode {other}")),
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_name_section(
    sc: &mut Cursor<'_>,
    module: &mut ParsedModule<'_>,
) -> std::result::Result<(), String> {
    while sc.remaining() > 0 {
        let sub_id = sc.read_u8()?;
        let sub_len = sc.read_u32_leb()? as usize;
        let Ok(sub_bytes) = sc.read_bytes(sub_len) else {
            return Ok(());
        };
        let mut sub = Cursor::new(sub_bytes);
        if sub_id == 1 || sub_id == 7 {
            let Ok(count) = sub.read_u32_leb() else {
                continue;
            };
            for _ in 0..count {
                let (Ok(idx), Ok(name)) = (sub.read_u32_leb(), sub.read_name()) else {
                    break;
                };
                if sub_id == 1 {
                    module.func_names.insert(idx, name);
                } else {
                    module.global_names.insert(idx, name);
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum BlockType {
    Empty,
    Value(ValType),
    TypeIdx(u32),
}

enum WasmInsn {
    Unreachable,
    Nop,
    Block(BlockType),
    Loop(BlockType),
    If(BlockType),
    Else,
    End,
    Br(u32),
    BrIf(u32),
    BrTable(Vec<u32>, u32),
    Return,
    Call(u32),
    CallIndirect(u32, u32),
    Drop,
    Select(Option<ValType>),
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    Load {
        op: u16,
        result: ValType,
        offset: u32,
    },
    Store {
        op: u16,
        offset: u32,
    },
    MemorySize,
    MemoryGrow,
    I32Const(i32),
    I64Const(i64),
    F32Const(u32),
    F64Const(u64),
    Unary {
        op: u16,
        pop: usize,
        push: Option<ValType>,
    },
    Binary {
        op: u16,
        push: ValType,
    },
    Reinterpret(ValType),
    MemoryCopy,
    MemoryFill,
    Unsupported,
}

fn read_block_type(c: &mut Cursor<'_>) -> std::result::Result<BlockType, String> {
    let raw = c.read_s33_leb()?;
    match raw {
        -64 => Ok(BlockType::Empty),
        -1 => Ok(BlockType::Value(ValType::I32)),
        -2 => Ok(BlockType::Value(ValType::I64)),
        -3 => Ok(BlockType::Value(ValType::F32)),
        -4 => Ok(BlockType::Value(ValType::F64)),
        n if n >= 0 => Ok(BlockType::TypeIdx(n as u32)),
        other => Err(format!("unsupported blocktype {other}")),
    }
}

fn resolve_block_sig<'a>(
    bt: BlockType,
    types: &'a [FuncType],
) -> std::result::Result<(Vec<ValType>, Vec<ValType>), String> {
    match bt {
        BlockType::Empty => Ok((Vec::new(), Vec::new())),
        BlockType::Value(ty) => Ok((Vec::new(), vec![ty])),
        BlockType::TypeIdx(idx) => {
            let ft = types
                .get(idx as usize)
                .ok_or_else(|| format!("out-of-range block type index {idx}"))?;
            if ft.results.len() > 1 {
                return Err("multi-value block result unsupported by Wasm.slaspec".to_string());
            }
            Ok((ft.params.clone(), ft.results.clone()))
        }
    }
}

fn decode_insn(c: &mut Cursor<'_>) -> std::result::Result<WasmInsn, String> {
    let op = c.read_u8()?;
    let insn = match op {
        0x00 => WasmInsn::Unreachable,
        0x01 => WasmInsn::Nop,
        0x02 => WasmInsn::Block(read_block_type(c)?),
        0x03 => WasmInsn::Loop(read_block_type(c)?),
        0x04 => WasmInsn::If(read_block_type(c)?),
        0x05 => WasmInsn::Else,
        0x0b => WasmInsn::End,
        0x0c => WasmInsn::Br(c.read_u32_leb()?),
        0x0d => WasmInsn::BrIf(c.read_u32_leb()?),
        0x0e => {
            let n = c.read_count(1)?;
            let mut labels = Vec::with_capacity(n as usize);
            for _ in 0..n {
                labels.push(c.read_u32_leb()?);
            }
            let default = c.read_u32_leb()?;
            WasmInsn::BrTable(labels, default)
        }
        0x0f => WasmInsn::Return,
        0x10 => WasmInsn::Call(c.read_u32_leb()?),
        0x11 => {
            let type_idx = c.read_u32_leb()?;
            let table_idx = c.read_u32_leb()?;
            WasmInsn::CallIndirect(type_idx, table_idx)
        }
        0x1a => WasmInsn::Drop,
        0x1b => WasmInsn::Select(None),
        0x1c => {
            let count = c.read_u32_leb()?;
            let mut ty = None;
            for idx in 0..count {
                let vt = ValType::from_wasm_byte(c.read_u8()?)?;
                if idx == 0 {
                    ty = Some(vt);
                }
            }
            WasmInsn::Select(ty)
        }
        0x20 => WasmInsn::LocalGet(c.read_u32_leb()?),
        0x21 => WasmInsn::LocalSet(c.read_u32_leb()?),
        0x22 => WasmInsn::LocalTee(c.read_u32_leb()?),
        0x23 => WasmInsn::GlobalGet(c.read_u32_leb()?),
        0x24 => WasmInsn::GlobalSet(c.read_u32_leb()?),
        0x28..=0x35 => {
            let _align = c.read_u32_leb()?;
            let offset = c.read_u32_leb()?;
            let result = match op {
                0x28 | 0x2c..=0x2f => ValType::I32,
                0x2a => ValType::F32,
                0x2b => ValType::F64,
                0x29 | 0x30..=0x35 => ValType::I64,
                _ => unreachable!(),
            };
            WasmInsn::Load {
                op: u16::from(op),
                result,
                offset,
            }
        }
        0x36..=0x3e => {
            let _align = c.read_u32_leb()?;
            let offset = c.read_u32_leb()?;
            WasmInsn::Store {
                op: u16::from(op),
                offset,
            }
        }
        0x3f => {
            let _mem = c.read_u8()?;
            WasmInsn::MemorySize
        }
        0x40 => {
            let _mem = c.read_u8()?;
            WasmInsn::MemoryGrow
        }
        0x41 => WasmInsn::I32Const(c.read_i32_leb()?),
        0x42 => WasmInsn::I64Const(c.read_i64_leb()?),
        0x43 => WasmInsn::F32Const(u32::from_le_bytes(c.read_bytes(4)?.try_into().unwrap())),
        0x44 => WasmInsn::F64Const(u64::from_le_bytes(c.read_bytes(8)?.try_into().unwrap())),
        0x45 | 0x50 | 0xa7..=0xbb | 0xc0..=0xc4 => {
            let push = match op {
                0x45 | 0x50 | 0xa7..=0xab | 0xc0 | 0xc1 => ValType::I32,
                0xac..=0xb1 | 0xc2..=0xc4 => ValType::I64,
                0xb2..=0xb6 => ValType::F32,
                0xb7..=0xbb => ValType::F64,
                _ => unreachable!(),
            };
            WasmInsn::Unary {
                op: u16::from(op),
                pop: 1,
                push: Some(push),
            }
        }
        0x46..=0x4f | 0x51..=0x66 => WasmInsn::Binary {
            op: u16::from(op),
            push: ValType::I32,
        },
        0x67..=0x69 | 0x8b..=0x91 => WasmInsn::Unary {
            op: u16::from(op),
            pop: 1,
            push: Some(if op <= 0x69 {
                ValType::I32
            } else {
                ValType::F32
            }),
        },
        0x79..=0x7b | 0x99..=0x9f => WasmInsn::Unary {
            op: u16::from(op),
            pop: 1,
            push: Some(if op <= 0x7b {
                ValType::I64
            } else {
                ValType::F64
            }),
        },
        0x6a..=0x78 => WasmInsn::Binary {
            op: u16::from(op),
            push: ValType::I32,
        },
        0x7c..=0x8a => WasmInsn::Binary {
            op: u16::from(op),
            push: ValType::I64,
        },
        0x92..=0x98 => WasmInsn::Binary {
            op: u16::from(op),
            push: ValType::F32,
        },
        0xa0..=0xa6 => WasmInsn::Binary {
            op: u16::from(op),
            push: ValType::F64,
        },
        0xbc => WasmInsn::Reinterpret(ValType::I32),
        0xbd => WasmInsn::Reinterpret(ValType::I64),
        0xbe => WasmInsn::Reinterpret(ValType::F32),
        0xbf => WasmInsn::Reinterpret(ValType::F64),
        0xfc => {
            let sub = c.read_u32_leb()?;
            match sub {
                0x00..=0x03 => WasmInsn::Unary {
                    op: 0xfc00 + sub as u16,
                    pop: 1,
                    push: Some(ValType::I32),
                },
                0x04..=0x07 => WasmInsn::Unary {
                    op: 0xfc00 + sub as u16,
                    pop: 1,
                    push: Some(ValType::I64),
                },
                0x08 => {
                    let _data = c.read_u32_leb()?;
                    let _mem = c.read_u8()?;
                    WasmInsn::Unsupported
                }
                0x09 => {
                    let _data = c.read_u32_leb()?;
                    WasmInsn::Unsupported
                }
                0x0a => {
                    let _dst = c.read_u8()?;
                    let _src = c.read_u8()?;
                    WasmInsn::MemoryCopy
                }
                0x0b => {
                    let _mem = c.read_u8()?;
                    WasmInsn::MemoryFill
                }
                0x0c | 0x0e => {
                    let _a = c.read_u32_leb()?;
                    let _b = c.read_u32_leb()?;
                    WasmInsn::Unsupported
                }
                0x0d | 0x0f..=0x11 => {
                    let _a = c.read_u32_leb()?;
                    WasmInsn::Unsupported
                }
                other => return Err(format!("unsupported 0xfc subopcode 0x{other:02x}")),
            }
        }
        other => return Err(format!("unsupported opcode 0x{other:02x}")),
    };
    Ok(insn)
}

#[inline]
/// The VA of the next byte appended to a region at `base` that holds `len`
/// bytes.
fn region_va(base: u32, len: usize) -> std::result::Result<u32, String> {
    u32::try_from(len)
        .ok()
        .and_then(|n| base.checked_add(n))
        .ok_or_else(|| "lowered code VA overflow".to_string())
}

/// Refuses lowered `.text` past `limit` bytes.
fn check_text_budget(
    text_out: &[u8],
    extra: usize,
    limit: usize,
) -> std::result::Result<(), String> {
    if text_out.len().saturating_add(extra) > limit {
        return Err(format!(
            "lowered .text exceeds {limit} bytes (input-proportional budget)"
        ));
    }
    Ok(())
}

fn push_record(out: &mut Vec<u8>, op: u16, ty: u8, h: u32, lo: u32, hi: u32) {
    let w0 = u32::from(op) | (u32::from(ty) << 16);
    out.extend_from_slice(&w0.to_le_bytes());
    out.extend_from_slice(&h.to_le_bytes());
    out.extend_from_slice(&lo.to_le_bytes());
    out.extend_from_slice(&hi.to_le_bytes());
}

#[inline]
fn patch_w2(out: &mut [u8], byte_off: usize, val: u32) {
    out[byte_off + 8..byte_off + 12].copy_from_slice(&val.to_le_bytes());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Function,
    Block,
    Loop,
    If,
    Else,
}

enum BranchFixup {
    /// Patch `w2` directly with target VA.
    RecordW2(usize),
    /// Patch a 4-byte entry at `jtab_offset` inside `.jtab`.
    JtabEntry(usize),
}

struct ControlFrame {
    kind: FrameKind,
    base_height: usize,
    params: Vec<ValType>,
    results: Vec<ValType>,
    outer_unreachable: bool,
    unreachable: bool,
    if_unless_off: Option<usize>,
    branch_fixups: Vec<(BranchFixup, Vec<(u32, u32, ValType)>)>,
}

impl ControlFrame {
    fn label_arity(&self) -> &[ValType] {
        if self.kind == FrameKind::Loop {
            &self.params
        } else {
            &self.results
        }
    }
}

fn lower_function_body(
    module: &ParsedModule<'_>,
    code: &CodeBody<'_>,
    sig: &FuncType,
    func_vas: &[u32],
    table_bases: &[u32],
    text_base: u32,
    jtab_base: u32,
    text_limit: usize,
    text_out: &mut Vec<u8>,
    jtab_out: &mut Vec<u8>,
) -> std::result::Result<(u32, u32), String> {
    if sig.params.len() > MAX_ARGS {
        return Err("parameter count exceeds Wasm.slaspec limit (1024)".to_string());
    }
    if sig.results.len() > 1 {
        return Err("multi-value return unsupported by Wasm.slaspec".to_string());
    }

    let start_off = text_out.len();
    let start_va = region_va(text_base, start_off)?;

    // Check the total before expanding: one declaration's `rep` is any u32.
    let total_locals = code
        .locals
        .iter()
        .fold(sig.params.len() as u64, |sum, (rep, _)| {
            sum.saturating_add(u64::from(*rep))
        });
    if total_locals > MAX_LOCALS as u64 {
        return Err(format!(
            "local count {total_locals} exceeds Wasm.slaspec limit (8192)"
        ));
    }
    let mut local_types = sig.params.clone();
    for (rep, ty) in &code.locals {
        local_types.extend(std::iter::repeat_n(*ty, *rep as usize));
    }

    // The prologue writes one record per parameter and local, before any
    // instruction is lowered: check it against the budget first.
    check_text_budget(text_out, local_types.len() * RECORD_BYTES, text_limit)
        .map_err(|e| format!("function prologue: {e}"))?;
    for (idx, ty) in sig.params.iter().enumerate() {
        let i = idx as u32;
        push_record(text_out, OP_PARAM, *ty as u8, 0, i, i);
    }
    for (idx, ty) in local_types.iter().enumerate().skip(sig.params.len()) {
        push_record(text_out, OP_ZERO, *ty as u8, 0, idx as u32, 0);
    }

    let mut frames = vec![ControlFrame {
        kind: FrameKind::Function,
        base_height: 0,
        params: Vec::new(),
        results: sig.results.clone(),
        outer_unreachable: false,
        unreachable: false,
        if_unless_off: None,
        branch_fixups: Vec::new(),
    }];
    let mut stack: Vec<ValType> = Vec::new();
    let mut c = Cursor::new(code.expr);

    while c.remaining() > 0 {
        check_text_budget(text_out, 0, text_limit)?;
        let insn = decode_insn(&mut c)?;
        let cur_unreachable = frames.last().expect("non-empty frame stack").unreachable;

        if cur_unreachable {
            match insn {
                WasmInsn::Block(bt) => {
                    let (params, results) = resolve_block_sig(bt, &module.types)?;
                    frames.push(ControlFrame {
                        kind: FrameKind::Block,
                        base_height: stack.len(),
                        params,
                        results,
                        outer_unreachable: true,
                        unreachable: true,
                        if_unless_off: None,
                        branch_fixups: Vec::new(),
                    });
                }
                WasmInsn::Loop(bt) => {
                    let (params, results) = resolve_block_sig(bt, &module.types)?;
                    frames.push(ControlFrame {
                        kind: FrameKind::Loop,
                        base_height: stack.len(),
                        params,
                        results,
                        outer_unreachable: true,
                        unreachable: true,
                        if_unless_off: None,
                        branch_fixups: Vec::new(),
                    });
                }
                WasmInsn::If(bt) => {
                    let (params, results) = resolve_block_sig(bt, &module.types)?;
                    frames.push(ControlFrame {
                        kind: FrameKind::If,
                        base_height: stack.len(),
                        params,
                        results,
                        outer_unreachable: true,
                        unreachable: true,
                        if_unless_off: None,
                        branch_fixups: Vec::new(),
                    });
                }
                WasmInsn::Else => {
                    let frame = frames
                        .last_mut()
                        .ok_or_else(|| "unexpected else".to_string())?;
                    if frame.kind != FrameKind::If {
                        return Err("else without matching if".to_string());
                    }
                    frame.kind = FrameKind::Else;
                    if !frame.outer_unreachable {
                        if let Some(off) = frame.if_unless_off.take() {
                            let target_va = region_va(text_base, text_out.len())?;
                            patch_w2(text_out, off, target_va);
                        }
                        frame.unreachable = false;
                        stack.truncate(frame.base_height);
                        stack.extend_from_slice(&frame.params);
                    }
                }
                WasmInsn::End => {
                    let popped = frames.pop().ok_or_else(|| "unexpected end".to_string())?;
                    if popped.kind == FrameKind::Function {
                        let had_branch = !popped.branch_fixups.is_empty();
                        if had_branch {
                            let end_va = region_va(text_base, text_out.len())?;
                            patch_block_fixups(
                                popped.branch_fixups,
                                end_va,
                                text_base,
                                text_limit,
                                text_out,
                                jtab_out,
                            )?;
                            if let Some(res_ty) = sig.results.first().copied() {
                                push_record(text_out, OP_RETVAL, res_ty as u8, 0, 0, 0);
                            }
                            push_record(text_out, OP_RETURN, 0, 0, 0, 0);
                        }
                        break;
                    }
                    let end_va = region_va(text_base, text_out.len())?;
                    if popped.kind == FrameKind::If
                        && !popped.outer_unreachable
                        && let Some(off) = popped.if_unless_off
                    {
                        patch_w2(text_out, off, end_va);
                    }
                    let had_branch = !popped.branch_fixups.is_empty();
                    patch_block_fixups(
                        popped.branch_fixups,
                        end_va,
                        text_base,
                        text_limit,
                        text_out,
                        jtab_out,
                    )?;
                    let resume_reachable =
                        !popped.outer_unreachable && (had_branch || popped.kind == FrameKind::If);
                    if let Some(parent) = frames.last_mut()
                        && resume_reachable
                    {
                        parent.unreachable = false;
                        stack.truncate(popped.base_height);
                        stack.extend_from_slice(&popped.results);
                    }
                }
                _ => {}
            }
            continue;
        }

        match insn {
            WasmInsn::Unreachable => {
                push_record(text_out, OP_UNREACHABLE, 0, stack.len() as u32, 0, 0);
                frames.last_mut().unwrap().unreachable = true;
            }
            WasmInsn::Nop => {}
            WasmInsn::Block(bt) => {
                let (params, results) = resolve_block_sig(bt, &module.types)?;
                let base_height = stack
                    .len()
                    .checked_sub(params.len())
                    .ok_or_else(|| "stack underflow entering block".to_string())?;
                frames.push(ControlFrame {
                    kind: FrameKind::Block,
                    base_height,
                    params,
                    results,
                    outer_unreachable: false,
                    unreachable: false,
                    if_unless_off: None,
                    branch_fixups: Vec::new(),
                });
            }
            WasmInsn::Loop(bt) => {
                let (params, results) = resolve_block_sig(bt, &module.types)?;
                let base_height = stack
                    .len()
                    .checked_sub(params.len())
                    .ok_or_else(|| "stack underflow entering loop".to_string())?;
                let loop_va = region_va(text_base, text_out.len())?;
                let mut frame = ControlFrame {
                    kind: FrameKind::Loop,
                    base_height,
                    params,
                    results,
                    outer_unreachable: false,
                    unreachable: false,
                    if_unless_off: None,
                    branch_fixups: Vec::new(),
                };
                // A loop's label is its header. Loops have no `else` to
                // patch, so the frame keeps the header VA in `if_unless_off`.
                frame.if_unless_off = Some(loop_va as usize);
                frames.push(frame);
            }
            WasmInsn::If(bt) => {
                let (params, results) = resolve_block_sig(bt, &module.types)?;
                let cond_height = stack.len();
                if cond_height < 1 + params.len() {
                    return Err("stack underflow entering if".to_string());
                }
                let base_height = cond_height - 1 - params.len();
                let unless_off = text_out.len();
                push_record(text_out, OP_BR_UNLESS, 0, cond_height as u32, 0, 0);
                stack.pop();
                frames.push(ControlFrame {
                    kind: FrameKind::If,
                    base_height,
                    params,
                    results,
                    outer_unreachable: false,
                    unreachable: false,
                    if_unless_off: Some(unless_off),
                    branch_fixups: Vec::new(),
                });
            }
            WasmInsn::Else => {
                let frame = frames
                    .last_mut()
                    .ok_or_else(|| "unexpected else".to_string())?;
                if frame.kind != FrameKind::If {
                    return Err("else without matching if".to_string());
                }
                let br_off = text_out.len();
                push_record(text_out, OP_BR, 0, 0, 0, 0);
                frame
                    .branch_fixups
                    .push((BranchFixup::RecordW2(br_off), Vec::new()));
                if let Some(unless_off) = frame.if_unless_off.take() {
                    let else_va = region_va(text_base, text_out.len())?;
                    patch_w2(text_out, unless_off, else_va);
                }
                frame.kind = FrameKind::Else;
                frame.unreachable = false;
                stack.truncate(frame.base_height);
                stack.extend_from_slice(&frame.params);
            }
            WasmInsn::End => {
                let popped = frames.pop().ok_or_else(|| "unexpected end".to_string())?;
                if popped.kind == FrameKind::Function {
                    let end_va = region_va(text_base, text_out.len())?;
                    patch_block_fixups(
                        popped.branch_fixups,
                        end_va,
                        text_base,
                        text_limit,
                        text_out,
                        jtab_out,
                    )?;
                    if let Some(res_ty) = sig.results.first().copied() {
                        let slot = stack
                            .len()
                            .checked_sub(1)
                            .ok_or_else(|| "missing return value on stack".to_string())?;
                        push_record(text_out, OP_RETVAL, res_ty as u8, slot as u32, 0, 0);
                    }
                    push_record(text_out, OP_RETURN, 0, 0, 0, 0);
                    break;
                }
                let end_va = region_va(text_base, text_out.len())?;
                if popped.kind == FrameKind::If
                    && let Some(off) = popped.if_unless_off
                {
                    patch_w2(text_out, off, end_va);
                }
                patch_block_fixups(
                    popped.branch_fixups,
                    end_va,
                    text_base,
                    text_limit,
                    text_out,
                    jtab_out,
                )?;
                stack.truncate(popped.base_height);
                stack.extend_from_slice(&popped.results);
            }
            WasmInsn::Br(depth) => {
                let target_idx = frame_index(&frames, depth)?;
                let moves = compute_branch_moves(&frames[target_idx], &stack)?;
                for (src, dst, ty) in &moves {
                    push_record(text_out, OP_MOVE, *ty as u8, *src, *dst, 0);
                }
                let br_off = text_out.len();
                if frames[target_idx].kind == FrameKind::Loop {
                    let loop_va = frames[target_idx]
                        .if_unless_off
                        .unwrap_or(start_va as usize) as u32;
                    push_record(text_out, OP_BR, 0, 0, loop_va, 0);
                } else {
                    push_record(text_out, OP_BR, 0, 0, 0, 0);
                    frames[target_idx]
                        .branch_fixups
                        .push((BranchFixup::RecordW2(br_off), Vec::new()));
                }
                frames.last_mut().unwrap().unreachable = true;
            }
            WasmInsn::BrIf(depth) => {
                let cond_height = stack.len();
                let target_idx = frame_index(&frames, depth)?;
                stack
                    .pop()
                    .ok_or_else(|| "stack underflow on br_if".to_string())?;
                let moves = compute_branch_moves(&frames[target_idx], &stack)?;
                if frames[target_idx].kind == FrameKind::Loop {
                    let loop_va = frames[target_idx]
                        .if_unless_off
                        .unwrap_or(start_va as usize) as u32;
                    emit_br_if_known_target(cond_height, loop_va, &moves, text_base, text_out)?;
                } else if moves.is_empty() {
                    let br_off = text_out.len();
                    push_record(text_out, OP_BR_IF, 0, cond_height as u32, 0, 0);
                    frames[target_idx]
                        .branch_fixups
                        .push((BranchFixup::RecordW2(br_off), Vec::new()));
                } else {
                    let unless_off = text_out.len();
                    push_record(text_out, OP_BR_UNLESS, 0, cond_height as u32, 0, 0);
                    for (src, dst, ty) in &moves {
                        push_record(text_out, OP_MOVE, *ty as u8, *src, *dst, 0);
                    }
                    let br_off = text_out.len();
                    push_record(text_out, OP_BR, 0, 0, 0, 0);
                    let after_va = region_va(text_base, text_out.len())?;
                    patch_w2(text_out, unless_off, after_va);
                    frames[target_idx]
                        .branch_fixups
                        .push((BranchFixup::RecordW2(br_off), Vec::new()));
                }
            }
            WasmInsn::BrTable(labels, default_label) => {
                let idx_height = stack.len();
                stack
                    .pop()
                    .ok_or_else(|| "stack underflow on br_table".to_string())?;
                let def_idx = frame_index(&frames, default_label)?;
                let def_moves = compute_branch_moves(&frames[def_idx], &stack)?;
                let def_off = text_out.len();
                let mut def_va = 0u32;
                if frames[def_idx].kind == FrameKind::Loop && def_moves.is_empty() {
                    def_va = frames[def_idx].if_unless_off.unwrap_or(start_va as usize) as u32;
                }
                push_record(
                    text_out,
                    OP_BR_TABLE_DEFAULT,
                    0,
                    idx_height as u32,
                    def_va,
                    labels.len() as u32,
                );
                let jtab_off = jtab_out.len();
                let jtab_va = region_va(jtab_base, jtab_off)?;
                push_record(text_out, OP_BR_TABLE, 0, idx_height as u32, jtab_va, 0);

                if !(frames[def_idx].kind == FrameKind::Loop && def_moves.is_empty()) {
                    if frames[def_idx].kind == FrameKind::Loop {
                        let loop_va =
                            frames[def_idx].if_unless_off.unwrap_or(start_va as usize) as u32;
                        let stub_va =
                            emit_move_stub(loop_va, &def_moves, text_base, text_limit, text_out)?;
                        patch_w2(text_out, def_off, stub_va);
                    } else {
                        frames[def_idx]
                            .branch_fixups
                            .push((BranchFixup::RecordW2(def_off), def_moves));
                    }
                }

                for label in labels {
                    let target_idx = frame_index(&frames, label)?;
                    let moves = compute_branch_moves(&frames[target_idx], &stack)?;
                    let entry_off = jtab_out.len();
                    jtab_out.extend_from_slice(&0u32.to_le_bytes());
                    if frames[target_idx].kind == FrameKind::Loop {
                        let loop_va = frames[target_idx]
                            .if_unless_off
                            .unwrap_or(start_va as usize)
                            as u32;
                        let target = if moves.is_empty() {
                            loop_va
                        } else {
                            emit_move_stub(loop_va, &moves, text_base, text_limit, text_out)?
                        };
                        jtab_out[entry_off..entry_off + 4].copy_from_slice(&target.to_le_bytes());
                    } else {
                        frames[target_idx]
                            .branch_fixups
                            .push((BranchFixup::JtabEntry(entry_off), moves));
                    }
                }

                frames.last_mut().unwrap().unreachable = true;
            }
            WasmInsn::Return => {
                if let Some(res_ty) = sig.results.first().copied() {
                    let slot = stack
                        .len()
                        .checked_sub(1)
                        .ok_or_else(|| "stack underflow on return".to_string())?;
                    push_record(text_out, OP_RETVAL, res_ty as u8, slot as u32, 0, 0);
                }
                push_record(text_out, OP_RETURN, 0, 0, 0, 0);
                frames.last_mut().unwrap().unreachable = true;
            }
            WasmInsn::Call(func_idx) => {
                let callee_sig = module.func_sig(func_idx)?.clone();
                if callee_sig.results.len() > 1 {
                    return Err("multi-value call result unsupported by Wasm.slaspec".to_string());
                }
                let argc = callee_sig.params.len();
                let base = stack
                    .len()
                    .checked_sub(argc)
                    .ok_or_else(|| "stack underflow on call".to_string())?;
                for (i, param_ty) in callee_sig.params.iter().enumerate() {
                    push_record(
                        text_out,
                        OP_ARG,
                        *param_ty as u8,
                        (base + i) as u32,
                        0,
                        i as u32,
                    );
                }
                let dest_va = *func_vas
                    .get(func_idx as usize)
                    .ok_or_else(|| format!("out-of-range callee index {func_idx}"))?;
                push_record(text_out, OP_CALL, 0, 0, dest_va, 0);
                stack.truncate(base);
                if let Some(res_ty) = callee_sig.results.first().copied() {
                    push_record(text_out, OP_RESULT, res_ty as u8, base as u32, 0, 0);
                    push_stack(&mut stack, res_ty)?;
                }
            }
            WasmInsn::CallIndirect(type_idx, table_idx) => {
                let callee_sig = module
                    .types
                    .get(type_idx as usize)
                    .ok_or_else(|| format!("out-of-range type index {type_idx}"))?
                    .clone();
                if callee_sig.results.len() > 1 {
                    return Err(
                        "multi-value call_indirect result unsupported by Wasm.slaspec".to_string(),
                    );
                }
                let argc = callee_sig.params.len();
                let elem_height = stack.len();
                let base = elem_height
                    .checked_sub(argc + 1)
                    .ok_or_else(|| "stack underflow on call_indirect".to_string())?;
                for (i, param_ty) in callee_sig.params.iter().enumerate() {
                    push_record(
                        text_out,
                        OP_ARG,
                        *param_ty as u8,
                        (base + i) as u32,
                        0,
                        i as u32,
                    );
                }
                let tbl_base = *table_bases
                    .get(table_idx as usize)
                    .ok_or_else(|| format!("out-of-range table index {table_idx}"))?;
                push_record(
                    text_out,
                    OP_CALL_INDIRECT,
                    0,
                    elem_height as u32,
                    tbl_base,
                    0,
                );
                stack.truncate(base);
                if let Some(res_ty) = callee_sig.results.first().copied() {
                    push_record(text_out, OP_RESULT, res_ty as u8, base as u32, 0, 0);
                    push_stack(&mut stack, res_ty)?;
                }
            }
            WasmInsn::Drop => {
                stack
                    .pop()
                    .ok_or_else(|| "stack underflow on drop".to_string())?;
            }
            WasmInsn::Select(explicit_ty) => {
                let h = stack.len();
                if h < 3 {
                    return Err("stack underflow on select".to_string());
                }
                let ty = explicit_ty.unwrap_or(stack[h - 3]);
                push_record(text_out, OP_SELECT, ty as u8, h as u32, 0, 0);
                stack.truncate(h - 2);
            }
            WasmInsn::LocalGet(idx) => {
                let ty = *local_types
                    .get(idx as usize)
                    .ok_or_else(|| format!("out-of-range local {idx}"))?;
                push_record(text_out, OP_LOCAL_GET, ty as u8, stack.len() as u32, idx, 0);
                push_stack(&mut stack, ty)?;
            }
            WasmInsn::LocalSet(idx) => {
                let ty = *local_types
                    .get(idx as usize)
                    .ok_or_else(|| format!("out-of-range local {idx}"))?;
                push_record(text_out, OP_LOCAL_SET, ty as u8, stack.len() as u32, idx, 0);
                stack
                    .pop()
                    .ok_or_else(|| "stack underflow on local.set".to_string())?;
            }
            WasmInsn::LocalTee(idx) => {
                let ty = *local_types
                    .get(idx as usize)
                    .ok_or_else(|| format!("out-of-range local {idx}"))?;
                if stack.is_empty() {
                    return Err("stack underflow on local.tee".to_string());
                }
                push_record(text_out, OP_LOCAL_TEE, ty as u8, stack.len() as u32, idx, 0);
            }
            WasmInsn::GlobalGet(idx) => {
                let g = module
                    .globals
                    .get(idx as usize)
                    .ok_or_else(|| format!("out-of-range global {idx}"))?;
                let wire_ty = if g.is_stack_pointer { 4 } else { g.ty as u8 };
                push_record(text_out, OP_GLOBAL_GET, wire_ty, stack.len() as u32, idx, 0);
                push_stack(&mut stack, g.ty)?;
            }
            WasmInsn::GlobalSet(idx) => {
                let g = module
                    .globals
                    .get(idx as usize)
                    .ok_or_else(|| format!("out-of-range global {idx}"))?;
                let wire_ty = if g.is_stack_pointer { 4 } else { g.ty as u8 };
                push_record(text_out, OP_GLOBAL_SET, wire_ty, stack.len() as u32, idx, 0);
                stack
                    .pop()
                    .ok_or_else(|| "stack underflow on global.set".to_string())?;
            }
            WasmInsn::Load { op, result, offset } => {
                if stack.is_empty() {
                    return Err("stack underflow on load".to_string());
                }
                push_record(text_out, op, 0, stack.len() as u32, offset, 0);
                *stack.last_mut().unwrap() = result;
            }
            WasmInsn::Store { op, offset } => {
                let h = stack.len();
                if h < 2 {
                    return Err("stack underflow on store".to_string());
                }
                push_record(text_out, op, 0, h as u32, offset, 0);
                stack.truncate(h - 2);
            }
            WasmInsn::MemorySize => {
                push_record(text_out, OP_MEMORY_SIZE, 0, stack.len() as u32, 0, 0);
                push_stack(&mut stack, ValType::I32)?;
            }
            WasmInsn::MemoryGrow => {
                if stack.is_empty() {
                    return Err("stack underflow on memory.grow".to_string());
                }
                push_record(text_out, OP_MEMORY_GROW, 0, stack.len() as u32, 0, 0);
            }
            WasmInsn::I32Const(v) => {
                push_record(text_out, OP_I32_CONST, 0, stack.len() as u32, v as u32, 0);
                push_stack(&mut stack, ValType::I32)?;
            }
            WasmInsn::I64Const(v) => {
                let bits = v as u64;
                push_record(
                    text_out,
                    OP_I64_CONST,
                    0,
                    stack.len() as u32,
                    bits as u32,
                    (bits >> 32) as u32,
                );
                push_stack(&mut stack, ValType::I64)?;
            }
            WasmInsn::F32Const(bits) => {
                push_record(text_out, OP_F32_CONST, 0, stack.len() as u32, bits, 0);
                push_stack(&mut stack, ValType::F32)?;
            }
            WasmInsn::F64Const(bits) => {
                push_record(
                    text_out,
                    OP_F64_CONST,
                    0,
                    stack.len() as u32,
                    bits as u32,
                    (bits >> 32) as u32,
                );
                push_stack(&mut stack, ValType::F64)?;
            }
            WasmInsn::Unary { op, pop, push } => {
                if stack.len() < pop {
                    return Err("stack underflow on unary op".to_string());
                }
                push_record(text_out, op, 0, stack.len() as u32, 0, 0);
                stack.truncate(stack.len() - pop);
                if let Some(ty) = push {
                    push_stack(&mut stack, ty)?;
                }
            }
            WasmInsn::Binary { op, push } => {
                if stack.len() < 2 {
                    return Err("stack underflow on binary op".to_string());
                }
                push_record(text_out, op, 0, stack.len() as u32, 0, 0);
                stack.truncate(stack.len() - 2);
                push_stack(&mut stack, push)?;
            }
            WasmInsn::Reinterpret(ty) => {
                let top = stack
                    .last_mut()
                    .ok_or_else(|| "stack underflow on reinterpret".to_string())?;
                *top = ty;
            }
            WasmInsn::MemoryCopy | WasmInsn::MemoryFill => {
                let h = stack.len();
                if h < 3 {
                    return Err("stack underflow on bulk memory op".to_string());
                }
                let op = if matches!(insn, WasmInsn::MemoryCopy) {
                    OP_MEMORY_COPY
                } else {
                    OP_MEMORY_FILL
                };
                push_record(text_out, op, 0, h as u32, 0, 0);
                stack.truncate(h - 3);
            }
            WasmInsn::Unsupported => {
                push_record(text_out, OP_UNSUPPORTED, 0, stack.len() as u32, 0, 0);
                frames.last_mut().unwrap().unreachable = true;
            }
        }
    }

    // Every `end` of the function frame pops it and stops the loop, so a
    // frame still open means the body ran out first.
    if !frames.is_empty() {
        return Err("code body ends before its final `end`".to_string());
    }

    let size = text_out.len() - start_off;
    Ok((start_va, size as u32))
}

fn push_stack(stack: &mut Vec<ValType>, ty: ValType) -> std::result::Result<(), String> {
    if stack.len() >= MAX_STACK {
        return Err("operand stack exceeds Wasm.slaspec limit (1024)".to_string());
    }
    stack.push(ty);
    Ok(())
}

fn frame_index(frames: &[ControlFrame], depth: u32) -> std::result::Result<usize, String> {
    let d = depth as usize;
    frames
        .len()
        .checked_sub(1 + d)
        .ok_or_else(|| format!("out-of-range branch depth {depth}"))
}

fn compute_branch_moves(
    target: &ControlFrame,
    stack: &[ValType],
) -> std::result::Result<Vec<(u32, u32, ValType)>, String> {
    let arity = target.label_arity();
    let src_base = stack
        .len()
        .checked_sub(arity.len())
        .ok_or_else(|| "stack underflow at branch".to_string())?;
    if src_base == target.base_height || arity.is_empty() {
        return Ok(Vec::new());
    }
    Ok(arity
        .iter()
        .enumerate()
        .map(|(k, ty)| ((src_base + k) as u32, (target.base_height + k) as u32, *ty))
        .collect())
}

fn emit_br_if_known_target(
    cond_height: usize,
    target_va: u32,
    moves: &[(u32, u32, ValType)],
    text_base: u32,
    text_out: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    if moves.is_empty() {
        push_record(text_out, OP_BR_IF, 0, cond_height as u32, target_va, 0);
        return Ok(());
    }
    let unless_off = text_out.len();
    push_record(text_out, OP_BR_UNLESS, 0, cond_height as u32, 0, 0);
    for (src, dst, ty) in moves {
        push_record(text_out, OP_MOVE, *ty as u8, *src, *dst, 0);
    }
    push_record(text_out, OP_BR, 0, 0, target_va, 0);
    let after_va = region_va(text_base, text_out.len())?;
    patch_w2(text_out, unless_off, after_va);
    Ok(())
}

fn emit_move_stub(
    target_va: u32,
    moves: &[(u32, u32, ValType)],
    text_base: u32,
    text_limit: usize,
    text_out: &mut Vec<u8>,
) -> std::result::Result<u32, String> {
    check_text_budget(text_out, (moves.len() + 1) * RECORD_BYTES, text_limit)?;
    let stub_va = region_va(text_base, text_out.len())?;
    for (src, dst, ty) in moves {
        push_record(text_out, OP_MOVE, *ty as u8, *src, *dst, 0);
    }
    push_record(text_out, OP_BR, 0, 0, target_va, 0);
    Ok(stub_va)
}

fn patch_block_fixups(
    fixups: Vec<(BranchFixup, Vec<(u32, u32, ValType)>)>,
    end_va: u32,
    text_base: u32,
    text_limit: usize,
    text_out: &mut Vec<u8>,
    jtab_out: &mut [u8],
) -> std::result::Result<(), String> {
    for (fixup, moves) in fixups {
        let resolved_va = if moves.is_empty() {
            end_va
        } else {
            emit_move_stub(end_va, &moves, text_base, text_limit, text_out)?
        };
        match fixup {
            BranchFixup::RecordW2(off) => patch_w2(text_out, off, resolved_va),
            BranchFixup::JtabEntry(off) => {
                jtab_out[off..off + 4].copy_from_slice(&resolved_va.to_le_bytes());
            }
        }
    }
    Ok(())
}

/// While bodies are lowered, an `OP_CALL` record carries the callee's
/// function index. Once every function's start VA is known, this rewrites
/// each one to that VA, so forward and mutually recursive calls resolve.
fn patch_direct_calls(text_out: &mut [u8], func_vas: &[u32]) {
    for rec in text_out.chunks_exact_mut(RECORD_BYTES) {
        let w0 = u32::from_le_bytes(rec[0..4].try_into().unwrap());
        if (w0 & 0xffff) as u16 == OP_CALL {
            let func_idx = u32::from_le_bytes(rec[8..12].try_into().unwrap()) as usize;
            if let Some(&va) = func_vas.get(func_idx) {
                rec[8..12].copy_from_slice(&va.to_le_bytes());
            }
        }
    }
}

fn lower_module(module: &ParsedModule<'_>, input_len: usize, path: String) -> Result<LoadedBinary> {
    // 1. Build `.memory` image slice(s) when linear memory or data segments exist.
    //    Normally `.memory` is one contiguous [0 .. max(max_data_end, requested)) buffer.
    //    Toolchains like Zig WASI place active data at a high offset (e.g. 0x1000000);
    //    materialize sparse segments separately so high-offset small data does not
    //    exceed the 16 MiB allocation cap, while still bounding total materialized bytes
    //    and keeping all memory strictly below CODE_BASE.
    let mut max_data_end: u64 = 0;
    for seg in &module.data_segments {
        let end = u64::from(seg.offset)
            .checked_add(seg.bytes.len() as u64)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: Wasm data segment overflow"))?;
        if end > CODE_BASE {
            return Err(err!(
                loader,
                "SectionOutOfBounds: Wasm data segment ends at 0x{end:x} (>= CODE_BASE 0x{CODE_BASE:x})"
            ));
        }
        if end > max_data_end {
            max_data_end = end;
        }
    }
    let has_memory = module.memory_initial_pages.is_some() || !module.data_segments.is_empty();
    let mem_regions: Vec<(u64, Vec<u8>)> = if has_memory {
        let requested = module
            .memory_initial_pages
            .unwrap_or(0)
            .saturating_mul(65536)
            .min(DEFAULT_LINEAR_MEMORY_FLOOR);
        let contiguous_size = max_data_end.max(requested);
        if contiguous_size <= MAX_MEMORY_MATERIALIZED_BYTES {
            let mut buf = vec![0u8; contiguous_size as usize];
            for seg in &module.data_segments {
                let start = seg.offset as usize;
                buf[start..start + seg.bytes.len()].copy_from_slice(seg.bytes);
            }
            if buf.is_empty() {
                Vec::new()
            } else {
                vec![(0, buf)]
            }
        } else {
            const MERGE_GAP_BYTES: u64 = 4096;
            let mut intervals: Vec<(u64, u64)> = Vec::new();
            if requested > 0 {
                intervals.push((0, requested));
            }
            for seg in &module.data_segments {
                if !seg.bytes.is_empty() {
                    let start = u64::from(seg.offset);
                    let end = start + seg.bytes.len() as u64;
                    intervals.push((start, end));
                }
            }
            intervals.sort_by_key(|&(start, end)| (start, end));
            let mut merged: Vec<(u64, u64)> = Vec::new();
            for (start, end) in intervals {
                if let Some(last) = merged.last_mut()
                    && start <= last.1.saturating_add(MERGE_GAP_BYTES)
                {
                    last.1 = last.1.max(end);
                } else {
                    merged.push((start, end));
                }
            }
            let total_bytes: u64 = merged
                .iter()
                .try_fold(0u64, |acc, &(s, e)| acc.checked_add(e - s))
                .ok_or_else(|| err!(loader, "SectionOutOfBounds: Wasm linear memory overflow"))?;
            if total_bytes > MAX_MEMORY_MATERIALIZED_BYTES {
                return Err(err!(
                    loader,
                    "SectionOutOfBounds: Wasm linear memory active data needs {total_bytes} bytes (> 16 MiB)"
                ));
            }
            let mut regions: Vec<(u64, Vec<u8>)> = merged
                .into_iter()
                .map(|(start, end)| (start, vec![0u8; (end - start) as usize]))
                .collect();
            for seg in &module.data_segments {
                if seg.bytes.is_empty() {
                    continue;
                }
                let seg_start = u64::from(seg.offset);
                let (base, buf) = regions
                    .iter_mut()
                    .find(|(base, buf)| {
                        seg_start >= *base
                            && seg_start + (seg.bytes.len() as u64) <= *base + (buf.len() as u64)
                    })
                    .ok_or_else(|| {
                        err!(
                            loader,
                            "SectionOutOfBounds: Wasm data segment missing region"
                        )
                    })?;
                let off = (seg_start - *base) as usize;
                buf[off..off + seg.bytes.len()].copy_from_slice(seg.bytes);
            }
            regions
        }
    } else {
        Vec::new()
    };

    // 2. Compute per-table layout inside `.table` at TABLE_BASE. An active
    // segment names a declared or imported table; table 0 is also accepted
    // in a module that declares none (it still gets a table of its own).
    let table_limit = module.table_count.max(1);
    if let Some(elem) = module.elems.iter().find(|e| e.table_idx >= table_limit) {
        return Err(err!(
            loader,
            "SectionOutOfBounds: Wasm element segment names table {} of {}",
            elem.table_idx,
            module.table_count
        ));
    }
    let num_tables = module.table_count.max(
        module
            .elems
            .iter()
            .map(|e| e.table_idx.saturating_add(1))
            .max()
            .unwrap_or(0),
    ) as usize;
    let mut table_sizes = vec![0usize; num_tables];
    for elem in &module.elems {
        let tidx = elem.table_idx as usize;
        let end = (elem.offset as usize)
            .checked_add(elem.func_indices.len())
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: Wasm element table overflow"))?;
        if end > 1_048_576 {
            return Err(err!(
                loader,
                "SectionOutOfBounds: Wasm element offset overflow ({end})"
            ));
        }
        if end > table_sizes[tidx] {
            table_sizes[tidx] = end;
        }
    }
    // Every table's slots, summed before anything is allocated for them.
    let total_table_bytes = table_sizes
        .iter()
        .fold(0u64, |sum, &cnt| sum.saturating_add(cnt as u64 * 4));
    if total_table_bytes > MAX_TABLE_MATERIALIZED_BYTES {
        return Err(err!(
            loader,
            "SectionOutOfBounds: Wasm tables need {total_table_bytes} bytes (> 16 MiB)"
        ));
    }
    let mut table_bases = Vec::with_capacity(num_tables);
    let mut table_cursor: u32 = TABLE_BASE as u32;
    for &cnt in &table_sizes {
        table_bases.push(table_cursor);
        table_cursor = table_cursor
            .checked_add((cnt * 4) as u32)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: .table VA overflow"))?;
    }
    let text_limit = input_len
        .saturating_mul(MAX_TEXT_BYTES_PER_INPUT_BYTE)
        .max(MAX_TEXT_FLOOR_BYTES)
        .min((TABLE_BASE - CODE_BASE) as usize);

    // 3. Lower imports as 16-byte stub functions, followed by every defined function body.
    let total_funcs = module.imported_funcs.len() + module.codes.len();
    let mut text_out = Vec::new();
    let mut jtab_out = Vec::new();
    let mut func_vas = vec![0u32; total_funcs];
    let mut functions = Vec::with_capacity(total_funcs);

    let stub_placeholder_vas: Vec<u32> = (0..total_funcs as u32).collect();

    for (idx, imp) in module.imported_funcs.iter().enumerate() {
        let va = CODE_BASE as u32 + text_out.len() as u32;
        func_vas[idx] = va;
        push_record(&mut text_out, OP_UNSUPPORTED, 0, 0, 0, 0);
        let name = module.func_name(idx as u32);
        let lib = imp.name.split_once("::").map(|(m, _)| m.to_string());
        functions.push(FunctionInfo {
            name,
            address: u64::from(va),
            size: RECORD_BYTES as u64,
            is_export: module.func_exports.contains_key(&(idx as u32)),
            is_import: true,
            origin: Some("wasm-import".to_string()),
            kind: Some("import".to_string()),
            source_section: Some(".text".to_string()),
            external_library: lib,
            is_thunk_like: true,
            thunk_target: None,
        });
    }

    for (def_idx, (code, &type_idx)) in module
        .codes
        .iter()
        .zip(module.defined_func_types.iter())
        .enumerate()
    {
        let func_idx = module.imported_funcs.len() + def_idx;
        let sig = module.types.get(type_idx as usize).ok_or_else(|| {
            err!(
                loader,
                "MalformedHeader: out-of-range type index {type_idx}"
            )
        })?;
        let (start_va, size) = lower_function_body(
            module,
            code,
            sig,
            &stub_placeholder_vas,
            &table_bases,
            CODE_BASE as u32,
            JTAB_BASE as u32,
            text_limit,
            &mut text_out,
            &mut jtab_out,
        )
        .map_err(|e| err!(loader, "UnsupportedFormat: Wasm function {func_idx}: {e}"))?;
        func_vas[func_idx] = start_va;
        let name = module.func_name(func_idx as u32);
        let is_export = module.func_exports.contains_key(&(func_idx as u32));
        functions.push(FunctionInfo {
            name,
            address: u64::from(start_va),
            size: u64::from(size),
            is_export,
            is_import: false,
            origin: Some(if is_export {
                "wasm-export".to_string()
            } else {
                "wasm-code".to_string()
            }),
            kind: Some("function".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        });
    }

    if text_out.is_empty() {
        push_record(&mut text_out, OP_RETURN, 0, 0, 0, 0);
    }

    // Patch direct calls now that every function start VA is resolved.
    patch_direct_calls(&mut text_out, &func_vas);

    // 4. Populate `.table` bytes now that function VAs are resolved.
    let mut table_out = vec![0u8; total_table_bytes as usize];
    let mut table_byte_offsets = Vec::with_capacity(num_tables);
    let mut acc = 0usize;
    for &cnt in &table_sizes {
        table_byte_offsets.push(acc);
        acc += cnt * 4;
    }
    for elem in &module.elems {
        let base_off = table_byte_offsets[elem.table_idx as usize];
        for (i, &fidx) in elem.func_indices.iter().enumerate() {
            let slot_off = base_off + (elem.offset as usize + i) * 4;
            let va = func_vas.get(fidx as usize).copied().unwrap_or(0);
            table_out[slot_off..slot_off + 4].copy_from_slice(&va.to_le_bytes());
        }
    }

    // 5. Build `.globals` image at GLOBAL_BASE (0xd000_0000), 16 bytes per global.
    let mut globals_out = vec![0u8; module.globals.len() * 16];
    let mut global_symbols = HashMap::new();
    for (idx, g) in module.globals.iter().enumerate() {
        let slot = idx * 16;
        match g.ty.size_bytes() {
            4 => globals_out[slot..slot + 4].copy_from_slice(&(g.init_bits as u32).to_le_bytes()),
            _ => globals_out[slot..slot + 8].copy_from_slice(&g.init_bits.to_le_bytes()),
        }
        if let Some(name) = module.global_names.get(&(idx as u32)) {
            global_symbols.insert(GLOBAL_BASE + slot as u64, name.clone());
        }
    }

    // Each region must end before the next one starts.
    let mem_total_bytes: usize = mem_regions.iter().map(|(_, b)| b.len()).sum();
    let mem_max_end = mem_regions
        .iter()
        .map(|(va, b)| va + b.len() as u64)
        .max()
        .unwrap_or(0);
    if mem_max_end > CODE_BASE {
        return Err(err!(
            loader,
            "SectionOutOfBounds: Wasm .memory ends at 0x{mem_max_end:x} and overlaps .text at 0x{CODE_BASE:x}"
        ));
    }
    for (name, base, len, next) in [
        (".text", CODE_BASE, text_out.len(), TABLE_BASE),
        (".table", TABLE_BASE, table_out.len(), JTAB_BASE),
        (".jtab", JTAB_BASE, jtab_out.len(), GLOBAL_BASE),
        (".globals", GLOBAL_BASE, globals_out.len(), 1 << 32),
    ] {
        if base + len as u64 > next {
            return Err(err!(
                loader,
                "SectionOutOfBounds: Wasm {name} holds {len} bytes and overlaps the next region at 0x{next:x}"
            ));
        }
    }

    // 6. Concatenate into flat DataBuffer ordered strictly by VA:
    //    .memory (0x0000_0000 .. <CODE_BASE), .text (0x8000_0000), .table (0x9000_0000),
    //    .jtab (0xa000_0000), .globals (0xd000_0000).
    let mut flat = Vec::with_capacity(
        mem_total_bytes + text_out.len() + table_out.len() + jtab_out.len() + globals_out.len(),
    );
    let mut sections = Vec::new();
    let mut push_sec = |name: &str, va: u64, bytes: &[u8], r: bool, w: bool, x: bool| {
        if bytes.is_empty() {
            return;
        }
        let off = flat.len() as u64;
        let sz = bytes.len() as u64;
        flat.extend_from_slice(bytes);
        sections.push(SectionInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: sz,
            file_offset: off,
            file_size: sz,
            is_executable: x,
            is_readable: r,
            is_writable: w,
        });
    };

    for (idx, (va, bytes)) in mem_regions.iter().enumerate() {
        let name = if idx == 0 { ".memory" } else { ".memory.data" };
        push_sec(name, *va, bytes, true, true, false);
    }
    push_sec(".text", CODE_BASE, &text_out, true, false, true);
    push_sec(".table", TABLE_BASE, &table_out, true, false, false);
    push_sec(".jtab", JTAB_BASE, &jtab_out, true, false, false);
    push_sec(".globals", GLOBAL_BASE, &globals_out, true, true, false);

    let entry_idx = module.start_func.or(module.export_start_candidate);
    let entry_point = entry_idx
        .and_then(|idx| func_vas.get(idx as usize).copied())
        .map(u64::from)
        .unwrap_or(0);

    let mut function_exports_by_va = BTreeMap::new();
    for (&idx, name) in &module.func_exports {
        if let Some(&va) = func_vas.get(idx as usize) {
            function_exports_by_va.insert(u64::from(va), name.clone());
        }
    }
    for (va, name) in function_exports_by_va {
        global_symbols.insert(va, name);
    }

    let load_spec = BinaryLoadSpec::new(
        "Wasm",
        CODE_BASE,
        "Wasm:LE:32:default",
        "default",
        "wasm-loader",
    );
    let architecture = ArchitectureDescriptor {
        processor: "Wasm".to_string(),
        endian: "little".to_string(),
        bitness: 32,
        variant: "default".to_string(),
        abi: Some("wasm".to_string()),
        raw_machine: "wasm32".to_string(),
    };

    LoadedBinaryBuilder::new(path, DataBuffer::Heap(flat))
        .format("Wasm")
        .architecture(architecture)
        .load_spec(load_spec)
        .image_base(CODE_BASE)
        .entry_point(entry_point)
        .add_sections(sections)
        .add_functions(functions)
        .add_global_symbols(global_symbols)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leb_u32(mut v: u32, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn leb_i32(mut v: i32, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
            out.push(if done { b } else { b | 0x80 });
            if done {
                break;
            }
        }
    }

    fn section(id: u8, payload: Vec<u8>, out: &mut Vec<u8>) {
        out.push(id);
        leb_u32(payload.len() as u32, out);
        out.extend_from_slice(&payload);
    }

    fn build_minimal_wasm(
        types: &[(&[u8], &[u8])],
        funcs: &[u32],
        exports: &[(&str, u32)],
        bodies: &[&[u8]],
        memory_pages: Option<u32>,
        data_segs: &[(u32, &[u8])],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&WASM_MAGIC);
        out.extend_from_slice(&WASM_CORE_VERSION);

        let mut sec1 = Vec::new();
        leb_u32(types.len() as u32, &mut sec1);
        for (p, r) in types {
            sec1.push(0x60);
            leb_u32(p.len() as u32, &mut sec1);
            sec1.extend_from_slice(p);
            leb_u32(r.len() as u32, &mut sec1);
            sec1.extend_from_slice(r);
        }
        section(1, sec1, &mut out);

        let mut sec3 = Vec::new();
        leb_u32(funcs.len() as u32, &mut sec3);
        for &t in funcs {
            leb_u32(t, &mut sec3);
        }
        section(3, sec3, &mut out);

        if let Some(pages) = memory_pages {
            let mut sec5 = vec![1, 0];
            leb_u32(pages, &mut sec5);
            section(5, sec5, &mut out);
        }

        if !exports.is_empty() {
            let mut sec7 = Vec::new();
            leb_u32(exports.len() as u32, &mut sec7);
            for (name, idx) in exports {
                leb_u32(name.len() as u32, &mut sec7);
                sec7.extend_from_slice(name.as_bytes());
                sec7.push(0x00);
                leb_u32(*idx, &mut sec7);
            }
            section(7, sec7, &mut out);
        }

        let mut sec10 = Vec::new();
        leb_u32(bodies.len() as u32, &mut sec10);
        for body in bodies {
            leb_u32(body.len() as u32, &mut sec10);
            sec10.extend_from_slice(body);
        }
        section(10, sec10, &mut out);

        if !data_segs.is_empty() {
            let mut sec11 = Vec::new();
            leb_u32(data_segs.len() as u32, &mut sec11);
            for (off, data) in data_segs {
                sec11.push(0x00);
                sec11.push(0x41);
                leb_i32(*off as i32, &mut sec11);
                sec11.push(0x0b);
                leb_u32(data.len() as u32, &mut sec11);
                sec11.extend_from_slice(data);
            }
            section(11, sec11, &mut out);
        }

        out
    }

    fn decode_records(bytes: &[u8]) -> Vec<(u16, u8, u32, u32, u32)> {
        bytes
            .chunks_exact(RECORD_BYTES)
            .map(|c| {
                let w0 = u32::from_le_bytes(c[0..4].try_into().unwrap());
                let w1 = u32::from_le_bytes(c[4..8].try_into().unwrap());
                let w2 = u32::from_le_bytes(c[8..12].try_into().unwrap());
                let w3 = u32::from_le_bytes(c[12..16].try_into().unwrap());
                ((w0 & 0xffff) as u16, (w0 >> 16) as u8, w1, w2, w3)
            })
            .collect()
    }

    #[test]
    fn rejects_component_model_and_accepts_core_v1_magic() {
        assert!(WasmLoader::looks_like(b"\0asm\x01\0\0\0\x01\x04"));
        assert!(!WasmLoader::looks_like(b"\0asm\x0d\0\x01\0\x00\x0a"));
    }

    #[test]
    fn lowers_add_if_loop_call_br_table_and_memory() {
        // func 0: (i32, i32) -> i32 : if (a == 0) 10 else a + b
        let body0 = [
            0x00, // 0 locals
            0x20, 0x00, // local.get 0
            0x45, // i32.eqz
            0x04, 0x7f, // if (result i32)
            0x41, 0x0a, // i32.const 10
            0x05, // else
            0x20, 0x00, // local.get 0
            0x20, 0x01, // local.get 1
            0x6a, // i32.add
            0x0b, // end if
            0x0b, // end func
        ];
        // func 1: (i32) -> i32 : calls func 0(p0, 32), adds mem[0]
        let body1 = [
            0x00, // 0 locals
            0x20, 0x00, // local.get 0
            0x41, 0x20, // i32.const 32
            0x10, 0x00, // call 0
            0x41, 0x00, // i32.const 0
            0x28, 0x02, 0x00, // i32.load align=2 offset=0
            0x6a, // i32.add
            0x0b, // end
        ];
        // func 2: (i32) -> i32 : br_table dispatching to 100 / 200 / default 300
        let body2 = [
            0x00, // 0 locals
            0x02, 0x40, // block 0
            0x02, 0x40, // block 1
            0x20, 0x00, // local.get 0
            0x0e, 0x01, 0x00, 0x01, // br_table [0] default 1
            0x0b, // end block 1
            0x41, 0x64, // i32.const 100
            0x0f, // return
            0x0b, // end block 0
            0x41, 0xc8, 0x01, // i32.const 200
            0x0b, // end func
        ];

        let wasm = build_minimal_wasm(
            &[(&[0x7f, 0x7f], &[0x7f]), (&[0x7f], &[0x7f])],
            &[0, 1, 1],
            &[("helper", 0), ("main", 1), ("switch_fn", 2)],
            &[&body0, &body1, &body2],
            Some(1),
            &[(0, &5u32.to_le_bytes())],
        );

        let loaded = WasmLoader::parse(DataBuffer::Heap(wasm), "suite.wasm".to_string())
            .expect("parse wasm");
        assert_eq!(loaded.format, "Wasm");
        assert_eq!(
            loaded
                .load_spec()
                .expect("load_spec")
                .pair
                .language_id
                .as_str(),
            "Wasm:LE:32:default"
        );
        assert_eq!(loaded.functions.len(), 3);
        let main_fn = loaded.functions.iter().find(|f| f.name == "main").unwrap();
        assert_eq!(loaded.entry_point, main_fn.address);

        let f0 = &loaded.functions[0];
        let recs0 = decode_records(
            loaded
                .view_bytes(f0.address, f0.size as usize)
                .expect("f0 text"),
        );
        assert_eq!(recs0[0].0, OP_PARAM);
        assert_eq!(recs0[1].0, OP_PARAM);
        assert!(recs0.iter().any(|r| r.0 == OP_BR_UNLESS));
        assert!(recs0.iter().any(|r| r.0 == OP_RETVAL && r.2 == 0));
        assert_eq!(recs0.last().unwrap().0, OP_RETURN);

        let recs1 = decode_records(
            loaded
                .view_bytes(main_fn.address, main_fn.size as usize)
                .expect("f1 text"),
        );
        let call_rec = recs1.iter().find(|r| r.0 == OP_CALL).expect("call record");
        assert_eq!(call_rec.3, f0.address as u32);
        assert!(recs1.iter().any(|r| r.0 == OP_RESULT && r.2 == 0));

        // Linear memory word initialized from data segment.
        assert_eq!(loaded.view_bytes(0, 4).unwrap(), &5u32.to_le_bytes());

        // switch_fn emits OP_BR_TABLE_DEFAULT + OP_BR_TABLE targeting .jtab.
        let f2 = &loaded.functions[2];
        let recs2 = decode_records(loaded.view_bytes(f2.address, f2.size as usize).unwrap());
        let jtab_rec = recs2
            .iter()
            .find(|r| r.0 == OP_BR_TABLE)
            .expect("br_table record");
        let jtab_entry = loaded.view_bytes(u64::from(jtab_rec.3), 4).unwrap();
        let entry_va = u32::from_le_bytes(jtab_entry.try_into().unwrap());
        assert!(u64::from(entry_va) >= f2.address);
    }

    fn parse_err(wasm: Vec<u8>) -> String {
        match WasmLoader::parse(DataBuffer::Heap(wasm), "malformed.wasm".to_string()) {
            Ok(_) => panic!("malformed module loaded"),
            Err(e) => format!("{e:#}"),
        }
    }

    /// One `() -> ()` function whose body is `body`.
    fn one_function(body: &[u8]) -> Vec<u8> {
        build_minimal_wasm(&[(&[], &[])], &[0], &[], &[body], None, &[])
    }

    /// `one_function(&[0x00, 0x0b])` split before its code section, so that
    /// a test can insert the sections that precede it.
    fn split_code_section() -> (Vec<u8>, Vec<u8>) {
        let mut out = one_function(&[0x00, 0x0b]);
        let code = out.split_off(out.len() - 6);
        assert_eq!(code, [10, 4, 1, 2, 0x00, 0x0b], "code section");
        (out, code)
    }

    #[test]
    fn a_huge_local_declaration_is_refused_before_it_is_expanded() {
        // One declaration of u32::MAX i32 locals, then `end`. Expanding it
        // first would push 4 Gi elements before the limit check.
        let mut body = vec![0x01];
        leb_u32(u32::MAX, &mut body);
        body.extend_from_slice(&[0x7f, 0x0b]);
        let err = parse_err(one_function(&body));
        assert!(err.contains("local count 4294967295 exceeds"), "{err}");

        // Two declarations whose sum passes u32::MAX.
        let mut body = vec![0x02];
        leb_u32(u32::MAX, &mut body);
        body.push(0x7f);
        leb_u32(2, &mut body);
        body.extend_from_slice(&[0x7f, 0x0b]);
        let err = parse_err(one_function(&body));
        assert!(err.contains("local count 4294967297 exceeds"), "{err}");
    }

    #[test]
    fn an_element_segment_naming_table_u32_max_is_refused() {
        // Element section (id 9) must precede the code section (id 10).
        let (out, code) = split_code_section();
        for table_idx in [u32::MAX, 0xFFFF_FFFE, 1] {
            let mut sec9 = Vec::new();
            leb_u32(1, &mut sec9);
            leb_u32(2, &mut sec9); // flags 2: active, explicit table index
            leb_u32(table_idx, &mut sec9);
            sec9.extend_from_slice(&[0x41, 0x00, 0x0b]); // offset: i32.const 0
            sec9.push(0x00); // elemkind funcref
            leb_u32(1, &mut sec9);
            leb_u32(0, &mut sec9);
            let mut wasm = out.clone();
            section(9, sec9, &mut wasm);
            wasm.extend_from_slice(&code);
            let err = parse_err(wasm);
            assert!(
                err.contains(&format!("names table {table_idx} of 0")),
                "{table_idx:#x}: {err}"
            );
        }
    }

    #[test]
    fn a_count_larger_than_the_remaining_bytes_is_refused_before_allocating() {
        // Type section: one functype with u32::MAX parameters and no bytes.
        let mut sec1 = vec![0x01, 0x60];
        leb_u32(u32::MAX, &mut sec1);
        let mut wasm = WASM_MAGIC.to_vec();
        wasm.extend_from_slice(&WASM_CORE_VERSION);
        section(1, sec1, &mut wasm);
        let err = parse_err(wasm);
        assert!(err.contains("vector of 4294967295 items exceeds"), "{err}");

        // br_table with u32::MAX labels in a short body.
        let mut body = vec![0x00, 0x0e];
        leb_u32(u32::MAX, &mut body);
        body.push(0x0b);
        let err = parse_err(one_function(&body));
        assert!(err.contains("vector of 4294967295 items exceeds"), "{err}");

        // Active element segment (flags 0) with u32::MAX function indices.
        let (mut out, code) = split_code_section();
        let mut sec9 = vec![0x01, 0x00, 0x41, 0x00, 0x0b];
        leb_u32(u32::MAX, &mut sec9);
        section(9, sec9, &mut out);
        out.extend_from_slice(&code);
        let err = parse_err(out);
        assert!(err.contains("vector of 4294967295 items exceeds"), "{err}");

        // Locals: u32::MAX declarations in a short body.
        let mut body = Vec::new();
        leb_u32(u32::MAX, &mut body);
        body.push(0x0b);
        let err = parse_err(one_function(&body));
        assert!(err.contains("vector of 4294967295 items exceeds"), "{err}");
    }

    #[test]
    fn many_large_tables_are_refused_before_they_are_materialized() {
        // Eight tables, each given one active element at slot 1_048_575:
        // 4 MiB of `.table` per table from a few bytes of input.
        let tables = 8u32;
        let (mut out, code) = split_code_section();
        let mut sec4 = Vec::new();
        leb_u32(tables, &mut sec4);
        for _ in 0..tables {
            sec4.extend_from_slice(&[0x70, 0x00, 0x00]); // funcref, min 0
        }
        section(4, sec4, &mut out);
        let mut sec9 = Vec::new();
        leb_u32(tables, &mut sec9);
        for t in 0..tables {
            leb_u32(2, &mut sec9); // flags 2: active, explicit table index
            leb_u32(t, &mut sec9);
            sec9.push(0x41);
            leb_i32(1_048_575, &mut sec9);
            sec9.push(0x0b);
            sec9.push(0x00); // elemkind funcref
            leb_u32(1, &mut sec9);
            leb_u32(0, &mut sec9);
        }
        section(9, sec9, &mut out);
        out.extend_from_slice(&code);
        assert!(out.len() < 256, "input is {} bytes", out.len());
        let err = parse_err(out);
        assert!(err.contains("tables need 33554432 bytes"), "{err}");
    }

    /// One function: push `params` i32s, enter a loop of type
    /// `(i32 x params) -> ()`, push one extra i32 and `params` more, then
    /// `br_table` with `labels` labels, all naming the loop. The extra value
    /// means every label needs a move stub of `params + 1` records.
    fn br_table_to_a_loop_with_params(params: usize, labels: u32) -> Vec<u8> {
        let mut body = vec![0x00];
        for _ in 0..params {
            body.extend_from_slice(&[0x41, 0x00]);
        }
        body.extend_from_slice(&[0x03, 0x01]); // loop (type 1)
        for _ in 0..=params {
            body.extend_from_slice(&[0x41, 0x00]);
        }
        body.extend_from_slice(&[0x41, 0x00, 0x0e]); // index; br_table
        leb_u32(labels, &mut body);
        body.extend(std::iter::repeat_n(0x00, labels as usize));
        body.extend_from_slice(&[0x00, 0x0b, 0x0b]); // default; end loop; end
        let loop_params = vec![0x7f; params];
        build_minimal_wasm(
            &[(&[], &[]), (&loop_params, &[])],
            &[0],
            &[],
            &[&body],
            None,
            &[],
        )
    }

    #[test]
    fn br_table_move_stubs_are_bounded_by_the_input_size() {
        // A few labels lower normally: the module itself is well formed.
        let small = br_table_to_a_loop_with_params(500, 4);
        let loaded = WasmLoader::parse(DataBuffer::Heap(small), "small.wasm".to_string())
            .expect("a small br_table to a loop with params loads");
        let text = loaded
            .sections
            .iter()
            .find(|s| s.name == ".text")
            .expect(".text");
        assert!(text.virtual_size > 4 * 501 * RECORD_BYTES as u64);

        // 4096 one-byte labels: each lowers to a 501-record stub, about
        // 32 MiB of `.text` from about 6 KiB of input.
        let wasm = br_table_to_a_loop_with_params(500, 4096);
        assert!(wasm.len() < 8192, "input is {} bytes", wasm.len());
        let err = parse_err(wasm);
        assert!(
            err.contains("lowered .text exceeds 16777216 bytes"),
            "{err}"
        );
    }

    #[test]
    fn function_prologues_count_against_the_text_budget() {
        // 200 `() -> ()` functions, each declaring 8191 i32 locals: 6 bytes
        // of input and 131,056 bytes of prologue records apiece.
        let funcs = [0u32; 200];
        let module = |body: &[u8]| {
            let bodies = vec![body; funcs.len()];
            build_minimal_wasm(&[(&[], &[])], &funcs, &[], &bodies, None, &[])
        };

        // A body with no instructions at all never reaches its final `end`.
        let err = parse_err(module(&[0x01, 0xff, 0x3f, 0x7f]));
        assert!(
            err.contains("code body ends before its final `end`"),
            "{err}"
        );

        // With `end`, the prologues are checked before they are written.
        let wasm = module(&[0x01, 0xff, 0x3f, 0x7f, 0x0b]);
        assert!(wasm.len() < 2048, "input is {} bytes", wasm.len());
        let err = parse_err(wasm);
        assert!(
            err.contains("function prologue: lowered .text exceeds 16777216 bytes"),
            "{err}"
        );
    }

    #[test]
    fn high_offset_active_data_materializes_sparse_memory_section() {
        let payload = b"zig-wasi-data-segment-24";
        let wasm = build_minimal_wasm(
            &[(&[], &[])],
            &[0],
            &[("_start", 0)],
            &[&[0x00, 0x0b]],
            Some(1),
            &[(0x100_0000, payload)],
        );
        let loaded = WasmLoader::parse(DataBuffer::Heap(wasm), "zig_wasi.wasm".to_string())
            .expect("high-offset small active data should materialize sparsely");
        let data_sec = loaded
            .sections
            .iter()
            .find(|s| s.virtual_address == 0x100_0000)
            .expect("sparse .memory.data section at 0x1000000");
        assert_eq!(data_sec.virtual_size, payload.len() as u64);
        assert_eq!(
            &loaded.data.as_slice()[data_sec.file_offset as usize
                ..(data_sec.file_offset + data_sec.file_size) as usize],
            payload
        );

        let oob = build_minimal_wasm(
            &[(&[], &[])],
            &[0],
            &[],
            &[&[0x00, 0x0b]],
            Some(1),
            &[(CODE_BASE as u32, b"abcd")],
        );
        let err = parse_err(oob);
        assert!(err.contains("SectionOutOfBounds"), "{err}");
    }

    #[test]
    fn module_without_start_or_entry_export_reports_zero_entry_point() {
        let wasm = build_minimal_wasm(
            &[(&[0x7f, 0x7f], &[0x7f])],
            &[0],
            &[("add", 0)],
            &[&[0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b]],
            None,
            &[],
        );
        let loaded = WasmLoader::parse(DataBuffer::Heap(wasm), "library.wasm".to_string())
            .expect("parse library wasm");
        assert_eq!(loaded.entry_point, 0);
    }
}

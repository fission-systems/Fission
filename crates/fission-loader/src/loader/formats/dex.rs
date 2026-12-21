//! Android DEX (`dex\n035` .. `dex\n040`) as a program for a `Dalvik` SLEIGH
//! language.
//!
//! The instruction streams (`code_item.insns`, payload pseudo-instructions
//! included) of every method are copied into one executable `.code` section,
//! each starting on a 16-byte boundary, and each method becomes a function
//! named `pkg.Class.method` (with the prototype when the name is overloaded
//! in its class). Branch offsets in Dalvik are relative to the instruction,
//! so the layout does not change what a branch means.
//!
//! Every instruction that carries a string, type, field or method index gets
//! the referenced item, rendered like `dexdump` renders it, in
//! `relocation_symbols` at the instruction's address. The same items are kept
//! as typed `PoolRecord`s (`LoadedBinary::pool_records`), one per index space
//! (`string_ids`, `type_ids`, `field_ids`, `method_ids`), for whoever resolves
//! the SLEIGH `cpool` operation the Dalvik specification uses. This loader does
//! not resolve it: a method lifts as it is.
//!
//! Not read: DEX container version 041 (several DEX files in one container),
//! compact DEX (`cdex`), ODEX/VDEX (quickened or OAT-embedded code), and
//! byte-swapped DEX.

use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, PoolConstant, PoolKind, PoolRecord, PoolSpace, SectionInfo,
};
use crate::prelude::*;
use std::collections::{BTreeMap, HashMap};

const CODE_BASE: u64 = 0x1000;
const METHOD_ALIGN: u64 = 16;
const HEADER_SIZE: usize = 0x70;
const ENDIAN_CONSTANT: u32 = 0x1234_5678;
const NO_INDEX: u32 = 0xffff_ffff;
/// A single instruction stream is at most this many 16-bit units (the format
/// allows 2^32; nothing real comes near this and the copy is bounded by it).
const MAX_INSNS_UNITS: u32 = 64 * 1024 * 1024;
const MAX_STRING: usize = 80;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: DEX {what}")
}

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| malformed("is truncated"))
}
fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| malformed("is truncated"))
}

fn uleb(b: &[u8], at: &mut usize) -> Result<u32> {
    let mut value = 0u32;
    for shift in (0..35).step_by(7) {
        let byte = *b.get(*at).ok_or_else(|| malformed("is truncated"))?;
        *at += 1;
        value |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(malformed("has an over-long LEB128 number"))
}

struct Dex<'a> {
    bytes: &'a [u8],
    strings: u32,
    string_off: usize,
    types: u32,
    type_off: usize,
    protos: u32,
    proto_off: usize,
    fields: u32,
    field_off: usize,
    methods: u32,
    method_off: usize,
}

impl Dex<'_> {
    fn string(&self, index: u32) -> Option<String> {
        if index >= self.strings {
            return None;
        }
        let at = self.string_off + index as usize * 4;
        let data = u32_at(self.bytes, at).ok()? as usize;
        let mut p = data;
        uleb(self.bytes, &mut p).ok()?; // length in UTF-16 units
        let rest = self.bytes.get(p..)?;
        let end = rest.iter().position(|b| *b == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }

    fn type_descriptor(&self, index: u32) -> Option<String> {
        if index >= self.types {
            return None;
        }
        self.string(u32_at(self.bytes, self.type_off + index as usize * 4).ok()?)
    }

    /// `(params)return` for a prototype.
    fn proto(&self, index: u32) -> Option<String> {
        if index >= self.protos {
            return None;
        }
        let at = self.proto_off + index as usize * 12;
        let ret = self.type_descriptor(u32_at(self.bytes, at + 4).ok()?)?;
        let params_off = u32_at(self.bytes, at + 8).ok()? as usize;
        let mut out = String::from("(");
        if params_off != 0 {
            let n = u32_at(self.bytes, params_off).ok()? as usize;
            for i in 0..n.min(255) {
                let t = u16_at(self.bytes, params_off + 4 + i * 2).ok()?;
                out.push_str(&self.type_descriptor(u32::from(t))?);
            }
        }
        out.push(')');
        out.push_str(&ret);
        Some(out)
    }

    /// `(class descriptor, name, prototype)` of a `method_id_item`.
    fn method(&self, index: u32) -> Option<(String, String, String)> {
        if index >= self.methods {
            return None;
        }
        let at = self.method_off + index as usize * 8;
        let class = u32::from(u16_at(self.bytes, at).ok()?);
        let proto = u32::from(u16_at(self.bytes, at + 2).ok()?);
        let name = u32_at(self.bytes, at + 4).ok()?;
        Some((
            self.type_descriptor(class)?,
            self.string(name)?,
            self.proto(proto)?,
        ))
    }

    fn method_text(&self, index: u32) -> Option<String> {
        let (class, name, proto) = self.method(index)?;
        Some(format!("{class}.{name}:{proto}"))
    }

    /// `(class descriptor, name, type descriptor)` of a `field_id_item`.
    fn field(&self, index: u32) -> Option<(String, String, String)> {
        if index >= self.fields {
            return None;
        }
        let at = self.field_off + index as usize * 8;
        let class = u32::from(u16_at(self.bytes, at).ok()?);
        let ty = u32::from(u16_at(self.bytes, at + 2).ok()?);
        let name = u32_at(self.bytes, at + 4).ok()?;
        Some((
            self.type_descriptor(class)?,
            self.string(name)?,
            self.type_descriptor(ty)?,
        ))
    }

    fn field_text(&self, index: u32) -> Option<String> {
        let (class, name, ty) = self.field(index)?;
        Some(format!("{class}.{name}:{ty}"))
    }

    /// The typed entry an instruction's `index` names in the table `kind`
    /// selects, with the descriptors as the file spells them (`Ljava/lang/String;`,
    /// `(I)V`). `None` when the index is outside its table.
    fn record(&self, kind: Ref, index: u32) -> Option<PoolRecord> {
        let mut record = PoolRecord {
            space: PoolSpace::DexStrings,
            token: index,
            kind: PoolKind::String,
            owner: None,
            name: None,
            descriptor: None,
            value: None,
        };
        match kind {
            Ref::None => return None,
            Ref::String | Ref::StringJumbo => {
                record.value = Some(PoolConstant::String(self.string(index)?));
            }
            Ref::Type => {
                record.space = PoolSpace::DexTypes;
                record.kind = PoolKind::Class;
                record.name = Some(self.type_descriptor(index)?);
            }
            Ref::Field => {
                let (class, name, ty) = self.field(index)?;
                record.space = PoolSpace::DexFields;
                record.kind = PoolKind::Field;
                record.owner = Some(class);
                record.name = Some(name);
                record.descriptor = Some(ty);
            }
            Ref::Method => {
                let (class, name, proto) = self.method(index)?;
                record.space = PoolSpace::DexMethods;
                record.kind = PoolKind::Method;
                record.owner = Some(class);
                record.name = Some(name);
                record.descriptor = Some(proto);
            }
        }
        Some(record)
    }
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars().take(MAX_STRING) {
        match ch {
            '"' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    if text.chars().count() > MAX_STRING {
        out.push_str("...");
    }
    out.push('"');
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ref {
    None,
    String,
    StringJumbo,
    Type,
    Field,
    Method,
}

/// Length in 16-bit units and the kind of index an opcode carries (Dalvik
/// bytecode, "Dalvik Executable instruction formats"). `None` for an opcode
/// the format does not define.
fn shape(op: u8) -> Option<(usize, Ref)> {
    Some(match op {
        0x00 | 0x01 | 0x04 | 0x07 | 0x0a..=0x12 | 0x1d | 0x1e | 0x21 | 0x27 | 0x28 => {
            (1, Ref::None)
        }
        0x02 | 0x05 | 0x08 | 0x13 | 0x15 | 0x16 | 0x19 | 0x29 => (2, Ref::None),
        0x03 | 0x06 | 0x09 | 0x14 | 0x17 | 0x26 | 0x2a | 0x2b | 0x2c => (3, Ref::None),
        0x18 => (5, Ref::None),
        0x1a => (2, Ref::String),
        0x1b => (3, Ref::StringJumbo),
        0x1c | 0x1f | 0x20 | 0x22 | 0x23 => (2, Ref::Type),
        0x24 | 0x25 => (3, Ref::Type),
        0x2d..=0x3d | 0x44..=0x51 | 0x90..=0xaf | 0xd0..=0xe2 => (2, Ref::None),
        0x52..=0x6d => (2, Ref::Field),
        0x6e..=0x72 | 0x74..=0x78 => (3, Ref::Method),
        0x7b..=0x8f | 0xb0..=0xcf => (1, Ref::None),
        0x3e..=0x43 | 0x73 | 0x79 | 0x7a => (1, Ref::None), // unused opcodes
        0xfa | 0xfb => (4, Ref::Method),                    // invoke-polymorphic
        0xfc | 0xfd => (3, Ref::None),                      // invoke-custom (call site)
        0xfe | 0xff => (2, Ref::None),                      // const-method-handle/type
        _ => return None,
    })
}

/// Index and length of the instruction at `at` (in units) of `insns`. A
/// payload pseudo-instruction is returned as `(len, Ref::None, None)`.
fn instruction(insns: &[u16], at: usize) -> Option<(usize, Ref, Option<u32>)> {
    let unit = *insns.get(at)?;
    let op = (unit & 0xff) as u8;
    if op == 0 && unit != 0 {
        let len = match unit {
            0x0100 => 4 + 2 * usize::from(*insns.get(at + 1)?),
            0x0200 => 2 + 4 * usize::from(*insns.get(at + 1)?),
            0x0300 => {
                let width = usize::from(*insns.get(at + 1)?);
                let count =
                    usize::from(*insns.get(at + 2)?) | (usize::from(*insns.get(at + 3)?) << 16);
                4 + (width.checked_mul(count)?.checked_add(1)?) / 2
            }
            _ => return None,
        };
        return Some((len, Ref::None, None));
    }
    let (len, kind) = shape(op)?;
    let index = match kind {
        Ref::None => None,
        Ref::StringJumbo => {
            Some(u32::from(*insns.get(at + 1)?) | (u32::from(*insns.get(at + 2)?) << 16))
        }
        _ => Some(u32::from(*insns.get(at + 1)?)),
    };
    Some((len, kind, index))
}

pub struct DexLoader;

impl DexLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.len() >= 8
            && bytes.starts_with(b"dex\n")
            && bytes[4..7].iter().all(u8::is_ascii_digit)
            && bytes[7] == 0
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if !Self::looks_like(bytes) {
            return Err(err!(loader, "Not a DEX file"));
        }
        let version: u32 = std::str::from_utf8(&bytes[4..7])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| malformed("version is not a number"))?;
        if !(35..=40).contains(&version) {
            return Err(err!(
                loader,
                "UnsupportedFormat: DEX version {version:03} (035 to 040 are read; 041 is a multi-DEX container)"
            ));
        }
        if bytes.len() < HEADER_SIZE {
            return Err(malformed("header is truncated"));
        }
        if u32_at(bytes, 0x28)? != ENDIAN_CONSTANT {
            return Err(err!(loader, "UnsupportedFormat: byte-swapped DEX"));
        }
        if u32_at(bytes, 0x24)? as usize != HEADER_SIZE {
            return Err(malformed("header_size is not 0x70"));
        }
        let table = |count_at: usize, size: usize| -> Result<(u32, usize)> {
            let count = u32_at(bytes, count_at)?;
            let off = u32_at(bytes, count_at + 4)? as usize;
            let end = (count as usize)
                .checked_mul(size)
                .and_then(|n| off.checked_add(n))
                .ok_or_else(|| malformed("table overflows"))?;
            if count > 0 && end > bytes.len() {
                return Err(malformed("table runs past the end of the file"));
            }
            Ok((count, off))
        };
        let (strings, string_off) = table(0x38, 4)?;
        let (types, type_off) = table(0x40, 4)?;
        let (protos, proto_off) = table(0x48, 12)?;
        let (fields, field_off) = table(0x50, 8)?;
        let (methods, method_off) = table(0x58, 8)?;
        let (class_count, class_off) = table(0x60, 32)?;
        let dex = Dex {
            bytes,
            strings,
            string_off,
            types,
            type_off,
            protos,
            proto_off,
            fields,
            field_off,
            methods,
            method_off,
        };

        // (method index, code_off) of every method with code, in class order.
        let mut coded: Vec<(u32, usize)> = Vec::new();
        for class in 0..class_count as usize {
            let def = class_off + class * 32;
            let data_off = u32_at(bytes, def + 24)? as usize;
            if data_off == 0 {
                continue;
            }
            let mut p = data_off;
            let static_fields = uleb(bytes, &mut p)?;
            let instance_fields = uleb(bytes, &mut p)?;
            let direct = uleb(bytes, &mut p)?;
            let virtual_ = uleb(bytes, &mut p)?;
            for _ in 0..u64::from(static_fields) + u64::from(instance_fields) {
                uleb(bytes, &mut p)?;
                uleb(bytes, &mut p)?;
            }
            for count in [direct, virtual_] {
                let mut method = 0u32;
                for _ in 0..count {
                    method = method.wrapping_add(uleb(bytes, &mut p)?);
                    uleb(bytes, &mut p)?; // access flags
                    let code = uleb(bytes, &mut p)? as usize;
                    if code != 0 {
                        coded.push((method, code));
                    }
                }
            }
        }

        let mut per_class_name: HashMap<(String, String), usize> = HashMap::new();
        for (method, _) in &coded {
            if let Some((class, name, _)) = dex.method(*method) {
                *per_class_name.entry((class, name)).or_default() += 1;
            }
        }

        let mut image: Vec<u8> = Vec::new();
        let mut functions = Vec::new();
        let mut relocation_symbols: HashMap<u64, String> = HashMap::new();
        let mut pool_records: BTreeMap<(PoolSpace, u32), PoolRecord> = BTreeMap::new();
        for (method, code_off) in coded {
            let (class, name, proto) = dex
                .method(method)
                .ok_or_else(|| malformed("has a method index outside its method table"))?;
            let size = u32_at(bytes, code_off + 12)?;
            if size > MAX_INSNS_UNITS {
                return Err(malformed("has an instruction stream that is too long"));
            }
            let start = code_off + 16;
            let end = (size as usize)
                .checked_mul(2)
                .and_then(|n| start.checked_add(n))
                .filter(|end| *end <= bytes.len())
                .ok_or_else(|| malformed("instruction stream runs past the end of the file"))?;
            let insns: Vec<u16> = bytes[start..end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            while image.len() as u64 % METHOD_ALIGN != 0 {
                image.push(0);
            }
            let address = CODE_BASE + image.len() as u64;
            let class_name = class
                .strip_prefix('L')
                .and_then(|c| c.strip_suffix(';'))
                .unwrap_or(&class)
                .replace('/', ".");
            let display = if per_class_name[&(class.clone(), name.clone())] > 1 {
                format!("{class_name}.{name}{proto}")
            } else {
                format!("{class_name}.{name}")
            };
            let mut at = 0usize;
            while at < insns.len() {
                let Some((len, kind, index)) = instruction(&insns, at) else {
                    break;
                };
                if let Some(index) = index {
                    let text = match kind {
                        Ref::String | Ref::StringJumbo => dex.string(index).map(|s| quote(&s)),
                        Ref::Type => dex.type_descriptor(index),
                        Ref::Field => dex.field_text(index),
                        Ref::Method => dex.method_text(index),
                        Ref::None => None,
                    };
                    if let Some(text) = text {
                        relocation_symbols.insert(address + at as u64 * 2, text);
                    }
                    if let Some(record) = dex.record(kind, index) {
                        pool_records.insert((record.space, record.token), record);
                    }
                }
                at += len;
            }
            functions.push(FunctionInfo {
                name: display,
                address,
                size: u64::from(size) * 2,
                is_export: false,
                is_import: false,
                origin: Some("dex-method".to_string()),
                kind: Some("code".to_string()),
                source_section: Some(".code".to_string()),
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            });
            image.extend_from_slice(&bytes[start..end]);
        }
        if image.is_empty() {
            image.push(0);
        }
        let size = image.len() as u64;
        let sections = vec![SectionInfo {
            name: ".code".to_string(),
            virtual_address: CODE_BASE,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        }];
        // The Dalvik variants differ in the opcodes they define (Oreo added
        // invoke-polymorphic/custom, ...); pick the one the file's version
        // came with.
        let (language, variant) = match version {
            35 | 36 => ("Dalvik:LE:32:DEX_Base", "DEX_Base"),
            37 => ("Dalvik:LE:32:DEX_Nougat", "DEX_Nougat"),
            38 => ("Dalvik:LE:32:DEX_Oreo", "DEX_Oreo"),
            39 => ("Dalvik:LE:32:DEX_Pie", "DEX_Pie"),
            _ => ("Dalvik:LE:32:DEX_Android13", "DEX_Android13"),
        };
        let load_spec = BinaryLoadSpec::new("DEX", CODE_BASE, language, variant, "dex-loader");
        let architecture = ArchitectureDescriptor {
            processor: "Dalvik".to_string(),
            endian: "little".to_string(),
            bitness: 32,
            variant: variant.to_string(),
            abi: Some("dalvik".to_string()),
            raw_machine: format!("dex-{version:03}"),
        };
        let global_symbols: HashMap<u64, String> = functions
            .iter()
            .map(|f| (f.address, f.name.clone()))
            .collect();
        let _ = NO_INDEX;
        LoadedBinaryBuilder::new(path, DataBuffer::Heap(image))
            .format("DEX")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(CODE_BASE)
            .entry_point(0)
            .is_64bit(false)
            .add_sections(sections)
            .add_functions(functions)
            .add_global_symbols(global_symbols)
            .add_relocation_symbols(relocation_symbols)
            .add_pool_records(pool_records.into_values())
            .build()
    }
}

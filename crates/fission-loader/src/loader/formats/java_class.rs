//! Java class files (JVMS §4) as a program for the `JVM:BE:32:default` SLEIGH
//! language.
//!
//! Each method's `Code` attribute is copied into one executable `.code`
//! section, every method starting on a 16-byte boundary: `tableswitch` and
//! `lookupswitch` pad to a multiple of four *from the start of the method's
//! code*, so a method must begin at an address with the same alignment as its
//! offset 0. Methods become functions named `Class.method` (with the
//! descriptor when the name is overloaded).
//!
//! The constant pool is not mapped. Instead every instruction that carries a
//! pool index (`invoke*`, `get/put*`, `new`, `ldc*`, ...) gets the referenced
//! entry, rendered as text, in `relocation_symbols` at the instruction's
//! address, so a call is named where it is made. The same entries are also
//! kept as typed `PoolRecord`s (`LoadedBinary::pool_records`), in the file's own
//! spelling, for whoever resolves the SLEIGH `cpool` operation the JVM
//! specification uses to read the pool. This loader does not resolve it:
//! lifting a method still shows the raw index.

use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, PoolConstant, PoolKind, PoolRecord, PoolSpace, SectionInfo,
};
use crate::prelude::*;
use std::collections::{BTreeMap, HashMap};

const MAGIC: [u8; 4] = [0xca, 0xfe, 0xba, 0xbe];
/// Methods start here and on every 16-byte boundary after it.
const CODE_BASE: u64 = 0x1000;
const METHOD_ALIGN: u64 = 16;
/// A method's code is at most 65,535 bytes (JVMS §4.7.3).
const MAX_CODE_LENGTH: u32 = 65_535;
const MAX_STRING: usize = 80;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: class file {what}")
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| malformed("is truncated"))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

#[derive(Clone, Debug)]
enum Entry {
    Unusable,
    Utf8(String),
    Integer(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    String(u16),
    /// `tag` is 9 (Fieldref), 10 (Methodref) or 11 (InterfaceMethodref).
    Ref {
        tag: u8,
        class: u16,
        name_and_type: u16,
    },
    NameAndType {
        name: u16,
        descriptor: u16,
    },
    MethodHandle {
        kind: u8,
        reference: u16,
    },
    MethodType(u16),
    /// `tag` is 17 (Dynamic) or 18 (InvokeDynamic).
    Dynamic {
        tag: u8,
        bootstrap: u16,
        name_and_type: u16,
    },
    Module(u16),
    Package(u16),
}

struct Pool(Vec<Entry>);

impl Pool {
    fn get(&self, index: u16) -> Option<&Entry> {
        self.0.get(index as usize)
    }

    fn utf8(&self, index: u16) -> Option<&str> {
        match self.get(index)? {
            Entry::Utf8(s) => Some(s),
            _ => None,
        }
    }

    fn class_name(&self, index: u16) -> Option<String> {
        match self.get(index)? {
            Entry::Class(name) => self.utf8(*name).map(|n| n.replace('/', ".")),
            _ => None,
        }
    }

    fn name_and_type(&self, index: u16) -> Option<(String, String)> {
        match self.get(index)? {
            Entry::NameAndType { name, descriptor } => Some((
                self.utf8(*name)?.to_string(),
                self.utf8(*descriptor)?.to_string(),
            )),
            _ => None,
        }
    }

    /// The entry an instruction's pool operand names, as typed data in the
    /// file's own spelling (internal names such as `java/io/PrintStream`).
    /// `None` for entries no instruction can load (`Utf8`, `NameAndType`,
    /// `Module`, `Package`) and for a reference that does not resolve.
    ///
    /// Not kept: a `MethodHandle`'s reference kind and the bootstrap-method
    /// index of a `Dynamic` / `InvokeDynamic` entry.
    fn record(&self, index: u16) -> Option<PoolRecord> {
        let mut record = PoolRecord {
            space: PoolSpace::ClassFilePool,
            token: u32::from(index),
            kind: PoolKind::Class,
            owner: None,
            name: None,
            descriptor: None,
            value: None,
        };
        match self.get(index)? {
            Entry::Unusable | Entry::Utf8(_) | Entry::NameAndType { .. } => return None,
            Entry::Module(_) | Entry::Package(_) => return None,
            Entry::Integer(v) => {
                record.kind = PoolKind::Integer;
                record.value = Some(PoolConstant::Int(*v));
            }
            Entry::Long(v) => {
                record.kind = PoolKind::Long;
                record.value = Some(PoolConstant::Long(*v));
            }
            Entry::Float(v) => {
                record.kind = PoolKind::Float;
                record.value = Some(PoolConstant::Float(v.to_bits()));
            }
            Entry::Double(v) => {
                record.kind = PoolKind::Double;
                record.value = Some(PoolConstant::Double(v.to_bits()));
            }
            Entry::Class(name) => {
                record.name = Some(self.utf8(*name)?.to_string());
            }
            Entry::String(s) => {
                let text = self.utf8(*s)?.to_string();
                record.kind = PoolKind::String;
                record.value = Some(PoolConstant::String(text));
            }
            Entry::Ref {
                tag,
                class,
                name_and_type,
            } => {
                let (name, descriptor) = self.name_and_type(*name_and_type)?;
                record.kind = match tag {
                    9 => PoolKind::Field,
                    10 => PoolKind::Method,
                    _ => PoolKind::InterfaceMethod,
                };
                record.owner = Some(self.class_internal_name(*class)?);
                record.name = Some(name);
                record.descriptor = Some(descriptor);
            }
            Entry::MethodHandle { reference, .. } => {
                let (owner, name, descriptor) = self.member_ref(*reference)?;
                record.kind = PoolKind::MethodHandle;
                record.owner = Some(owner);
                record.name = Some(name);
                record.descriptor = Some(descriptor);
            }
            Entry::MethodType(d) => {
                record.kind = PoolKind::MethodType;
                record.descriptor = Some(self.utf8(*d)?.to_string());
            }
            Entry::Dynamic {
                tag, name_and_type, ..
            } => {
                let (name, descriptor) = self.name_and_type(*name_and_type)?;
                record.kind = if *tag == 17 {
                    PoolKind::Dynamic
                } else {
                    PoolKind::InvokeDynamic
                };
                record.name = Some(name);
                record.descriptor = Some(descriptor);
            }
        }
        Some(record)
    }

    /// `(owner, name, descriptor)` of a Fieldref / Methodref /
    /// InterfaceMethodref, and nothing for any other entry: a method handle
    /// names one of these (JVMS 4.4.8), so a handle that names itself or
    /// another handle is malformed, not something to follow.
    fn member_ref(&self, index: u16) -> Option<(String, String, String)> {
        match self.get(index)? {
            Entry::Ref {
                class,
                name_and_type,
                ..
            } => {
                let (name, descriptor) = self.name_and_type(*name_and_type)?;
                Some((self.class_internal_name(*class)?, name, descriptor))
            }
            _ => None,
        }
    }

    fn class_internal_name(&self, index: u16) -> Option<String> {
        match self.get(index)? {
            Entry::Class(name) => self.utf8(*name).map(str::to_string),
            _ => None,
        }
    }

    /// An entry as one line of text: `pkg.Class.method:(I)V`, `"text"`, `42`.
    fn describe(&self, index: u16) -> Option<String> {
        Some(match self.get(index)? {
            Entry::Unusable => return None,
            Entry::Utf8(s) => quote(s),
            Entry::Integer(v) => v.to_string(),
            Entry::Float(v) => format!("{v}"),
            Entry::Long(v) => format!("{v}L"),
            Entry::Double(v) => format!("{v}"),
            Entry::Class(_) => self.class_name(index)?,
            Entry::String(s) => quote(self.utf8(*s)?),
            Entry::Ref {
                class,
                name_and_type,
                ..
            } => {
                let (name, descriptor) = self.name_and_type(*name_and_type)?;
                format!("{}.{name}:{descriptor}", self.class_name(*class)?)
            }
            Entry::NameAndType { .. } => {
                let (name, descriptor) = self.name_and_type(index)?;
                format!("{name}:{descriptor}")
            }
            Entry::MethodHandle { kind, reference } => {
                let (owner, name, descriptor) = self.member_ref(*reference)?;
                format!(
                    "handle{kind}:{}.{name}:{descriptor}",
                    owner.replace('/', ".")
                )
            }
            Entry::MethodType(d) => self.utf8(*d)?.to_string(),
            Entry::Dynamic {
                bootstrap,
                name_and_type,
                ..
            } => {
                let (name, descriptor) = self.name_and_type(*name_and_type)?;
                format!("#{bootstrap}.{name}:{descriptor}")
            }
            Entry::Module(n) | Entry::Package(n) => self.utf8(*n)?.to_string(),
        })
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

fn read_pool(c: &mut Cursor<'_>) -> Result<Pool> {
    let count = c.u16()? as usize;
    if count == 0 {
        return Err(malformed("has an empty constant pool"));
    }
    let mut entries = vec![Entry::Unusable; count];
    let mut index = 1usize;
    while index < count {
        let tag = c.u8()?;
        let (entry, wide) = match tag {
            1 => {
                let len = c.u16()? as usize;
                // Modified UTF-8: ordinary text decodes as UTF-8; the NUL and
                // supplementary-character encodings come out as replacement
                // characters, which is a label, not data.
                (
                    Entry::Utf8(String::from_utf8_lossy(c.take(len)?).into_owned()),
                    false,
                )
            }
            3 => (Entry::Integer(c.u32()? as i32), false),
            4 => (Entry::Float(f32::from_bits(c.u32()?)), false),
            5 => {
                let hi = u64::from(c.u32()?);
                let lo = u64::from(c.u32()?);
                (Entry::Long(((hi << 32) | lo) as i64), true)
            }
            6 => {
                let hi = u64::from(c.u32()?);
                let lo = u64::from(c.u32()?);
                (Entry::Double(f64::from_bits((hi << 32) | lo)), true)
            }
            7 => (Entry::Class(c.u16()?), false),
            8 => (Entry::String(c.u16()?), false),
            9..=11 => (
                Entry::Ref {
                    tag,
                    class: c.u16()?,
                    name_and_type: c.u16()?,
                },
                false,
            ),
            12 => (
                Entry::NameAndType {
                    name: c.u16()?,
                    descriptor: c.u16()?,
                },
                false,
            ),
            15 => (
                Entry::MethodHandle {
                    kind: c.u8()?,
                    reference: c.u16()?,
                },
                false,
            ),
            16 => (Entry::MethodType(c.u16()?), false),
            17 | 18 => (
                Entry::Dynamic {
                    tag,
                    bootstrap: c.u16()?,
                    name_and_type: c.u16()?,
                },
                false,
            ),
            19 => (Entry::Module(c.u16()?), false),
            20 => (Entry::Package(c.u16()?), false),
            other => return Err(malformed(&format!("has constant pool tag {other}"))),
        };
        entries[index] = entry;
        index += if wide { 2 } else { 1 };
    }
    Ok(Pool(entries))
}

struct Method {
    name: String,
    descriptor: String,
    code: Option<Vec<u8>>,
}

fn skip_attributes(c: &mut Cursor<'_>) -> Result<()> {
    for _ in 0..c.u16()? {
        c.u16()?;
        let len = c.u32()? as usize;
        c.take(len)?;
    }
    Ok(())
}

fn read_member_count(c: &mut Cursor<'_>, pool: &Pool, keep_code: bool) -> Result<Vec<Method>> {
    let count = c.u16()?;
    let mut out = Vec::new();
    for _ in 0..count {
        c.u16()?; // access flags
        let name = pool
            .utf8(c.u16()?)
            .ok_or_else(|| malformed("names a member badly"))?
            .to_string();
        let descriptor = pool
            .utf8(c.u16()?)
            .ok_or_else(|| malformed("gives a member a bad descriptor"))?
            .to_string();
        let mut code = None;
        for _ in 0..c.u16()? {
            let attr_name = c.u16()?;
            let len = c.u32()? as usize;
            let body = c.take(len)?;
            if keep_code && pool.utf8(attr_name) == Some("Code") {
                let mut a = Cursor { data: body, pos: 0 };
                a.u16()?; // max_stack
                a.u16()?; // max_locals
                let code_length = a.u32()?;
                if code_length > MAX_CODE_LENGTH {
                    return Err(malformed("has a method longer than 65,535 bytes"));
                }
                code = Some(a.take(code_length as usize)?.to_vec());
            }
        }
        out.push(Method {
            name,
            descriptor,
            code,
        });
    }
    Ok(out)
}

/// The constant-pool index an instruction at `code[at]` carries, and its
/// length, or `None` for an opcode that is not recognised (the walk stops:
/// the bytes after it cannot be trusted to start an instruction).
fn instruction(code: &[u8], at: usize) -> Option<(usize, Option<u16>)> {
    let op = *code.get(at)?;
    let u16_at =
        |i: usize| -> Option<u16> { Some(u16::from_be_bytes([*code.get(i)?, *code.get(i + 1)?])) };
    let i32_at = |i: usize| -> Option<i32> {
        Some(i32::from_be_bytes([
            *code.get(i)?,
            *code.get(i + 1)?,
            *code.get(i + 2)?,
            *code.get(i + 3)?,
        ]))
    };
    Some(match op {
        0x12 => (2, Some(u16::from(*code.get(at + 1)?))), // ldc
        0x13 | 0x14 => (3, Some(u16_at(at + 1)?)),        // ldc_w, ldc2_w
        0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => (3, Some(u16_at(at + 1)?)),
        0xb9 | 0xba => (5, Some(u16_at(at + 1)?)), // invokeinterface, invokedynamic
        0xc5 => (4, Some(u16_at(at + 1)?)),        // multianewarray
        0x10 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => (2, None),
        0x11 | 0x84 | 0x99..=0xa8 | 0xc6 | 0xc7 => (3, None),
        0xc8 | 0xc9 => (5, None),
        0xc4 => (if *code.get(at + 1)? == 0x84 { 6 } else { 4 }, None), // wide
        0xaa => {
            let base = (at + 4) & !3;
            let low = i32_at(base + 4)?;
            let high = i32_at(base + 8)?;
            let n = i64::from(high)
                .checked_sub(i64::from(low))?
                .checked_add(1)?;
            if !(0..=0x1_0000).contains(&n) {
                return None;
            }
            (base + 12 + 4 * n as usize - at, None)
        }
        0xab => {
            let base = (at + 4) & !3;
            let n = i32_at(base + 4)?;
            if !(0..=0x1_0000).contains(&n) {
                return None;
            }
            (base + 8 + 8 * n as usize - at, None)
        }
        0x00..=0x0f
        | 0x1a..=0x35
        | 0x3b..=0x83
        | 0x85..=0x98
        | 0xac..=0xb1
        | 0xbe
        | 0xbf
        | 0xc2
        | 0xc3 => (1, None),
        _ => return None,
    })
}

pub struct JavaClassLoader;

impl JavaClassLoader {
    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let mut c = Cursor {
            data: bytes,
            pos: 0,
        };
        if c.take(4)? != MAGIC {
            return Err(err!(loader, "Not a Java class file"));
        }
        let _minor = c.u16()?;
        let major = c.u16()?;
        if major < 45 {
            return Err(malformed("has a major version below 45"));
        }
        let pool = read_pool(&mut c)?;
        c.u16()?; // access flags
        let this_class = pool
            .class_name(c.u16()?)
            .ok_or_else(|| malformed("has no valid this_class"))?;
        c.u16()?; // super_class
        for _ in 0..c.u16()? {
            c.u16()?; // interfaces
        }
        // Fields have the same shape as methods and no code.
        let _fields = read_member_count(&mut c, &pool, false)?;
        let methods = read_member_count(&mut c, &pool, true)?;
        skip_attributes(&mut c)?;

        let mut overloaded: HashMap<&str, usize> = HashMap::new();
        for m in &methods {
            *overloaded.entry(m.name.as_str()).or_default() += 1;
        }

        let mut image: Vec<u8> = Vec::new();
        let mut functions = Vec::new();
        let mut relocation_symbols: HashMap<u64, String> = HashMap::new();
        let mut pool_records: BTreeMap<u16, PoolRecord> = BTreeMap::new();
        let mut entry_point = CODE_BASE;
        let mut entry_found = false;
        for method in &methods {
            let Some(code) = &method.code else { continue };
            while image.len() as u64 % METHOD_ALIGN != 0 {
                image.push(0);
            }
            let address = CODE_BASE + image.len() as u64;
            let name = if overloaded[method.name.as_str()] > 1 {
                format!("{this_class}.{}{}", method.name, method.descriptor)
            } else {
                format!("{this_class}.{}", method.name)
            };
            if method.name == "main" && method.descriptor == "([Ljava/lang/String;)V" {
                entry_point = address;
                entry_found = true;
            }
            let mut at = 0usize;
            while at < code.len() {
                let Some((len, cp)) = instruction(code, at) else {
                    break;
                };
                if let Some(index) = cp {
                    if let Some(text) = pool.describe(index) {
                        relocation_symbols.insert(address + at as u64, text);
                    }
                    if let Some(record) = pool.record(index) {
                        pool_records.insert(index, record);
                    }
                }
                at += len;
            }
            functions.push(FunctionInfo {
                name,
                address,
                size: code.len() as u64,
                is_export: method.name == "main" || method.name == "<clinit>",
                is_import: false,
                origin: Some("java-class-method".to_string()),
                kind: Some("code".to_string()),
                source_section: Some(".code".to_string()),
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            });
            image.extend_from_slice(code);
        }
        if image.is_empty() {
            // An interface or an all-`abstract` class has no code to lift;
            // the file is still a valid program with nothing in it.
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
        let _ = entry_found;
        let global_symbols: BTreeMap<u64, String> = functions
            .iter()
            .map(|f| (f.address, f.name.clone()))
            .collect();
        let load_spec = BinaryLoadSpec::new(
            "Java class",
            CODE_BASE,
            "JVM:BE:32:default",
            "default",
            "java-class-loader",
        );
        let architecture = ArchitectureDescriptor {
            processor: "JVM".to_string(),
            endian: "big".to_string(),
            bitness: 32,
            variant: "default".to_string(),
            abi: Some("jvm".to_string()),
            raw_machine: format!("class-v{major}"),
        };
        LoadedBinaryBuilder::new(path, DataBuffer::Heap(image))
            .format("Java class")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(CODE_BASE)
            .entry_point(entry_point)
            .is_64bit(false)
            .add_sections(sections)
            .add_functions(functions)
            .add_global_symbols(global_symbols.into_iter().collect())
            .add_relocation_symbols(relocation_symbols)
            .add_pool_records(pool_records.into_values())
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::instruction;

    /// A switch's padding runs to the next multiple of four *from the start of
    /// the code*, so the same switch has a different length at 0, 1, 2 and 3
    /// modulo four. The method bodies are hand-assembled (JVMS §6.5).
    #[test]
    fn tableswitch_and_lookupswitch_lengths_follow_the_padding() {
        for lead in 0..8usize {
            let mut code = vec![0u8; lead];
            code.push(0xaa); // tableswitch
            while code.len() % 4 != 0 {
                code.push(0);
            }
            code.extend_from_slice(&[0, 0, 0, 20]); // default
            code.extend_from_slice(&1i32.to_be_bytes()); // low
            code.extend_from_slice(&2i32.to_be_bytes()); // high
            code.extend_from_slice(&[0; 8]); // two offsets
            let end = code.len();
            code.push(0xb1); // return
            let (len, cp) = instruction(&code, lead).expect("tableswitch");
            assert_eq!(
                (lead + len, cp),
                (end, None),
                "tableswitch after {lead} bytes"
            );

            let mut code = vec![0u8; lead];
            code.push(0xab); // lookupswitch
            while code.len() % 4 != 0 {
                code.push(0);
            }
            code.extend_from_slice(&[0, 0, 0, 20]); // default
            code.extend_from_slice(&2i32.to_be_bytes()); // npairs
            code.extend_from_slice(&[0; 16]); // two pairs
            let end = code.len();
            code.push(0xb1);
            let (len, _) = instruction(&code, lead).expect("lookupswitch");
            assert_eq!(lead + len, end, "lookupswitch after {lead} bytes");
        }
    }

    #[test]
    fn an_unknown_opcode_or_a_huge_switch_stops_the_walk() {
        assert!(instruction(&[0xfe], 0).is_none());
        let mut code = vec![0xaa, 0, 0, 0, 0, 0, 0, 0];
        code.extend_from_slice(&0i32.to_be_bytes());
        code.extend_from_slice(&i32::MAX.to_be_bytes());
        assert!(instruction(&code, 0).is_none());
    }
}

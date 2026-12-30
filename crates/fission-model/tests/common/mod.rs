//! Helpers shared by the integration tests and by the unit tests of the
//! analyzers, which build their synthetic files here.

// Each test binary uses part of this module.
#![allow(dead_code)]

use std::path::PathBuf;

use fission_util::tempdir::{TempDir, tempdir};

/// A file holding `contents`, in a directory that goes away with the first value.
pub fn temp_file(contents: &[u8]) -> (TempDir, PathBuf) {
    let directory = tempdir().expect("temporary directory");
    let path = directory.path().join("input.bin");
    std::fs::write(&path, contents).expect("temporary file");
    (directory, path)
}

/// A safetensors file: the header's length, `header`, then `data` zero bytes.
pub fn safetensors(header: &str, data: usize) -> Vec<u8> {
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(header.as_bytes());
    bytes.resize(bytes.len() + data, 0);
    bytes
}

/// `builtins.len("x")` on load, protocol 0.
pub const CALL_LEN_P0: &[u8] = b"cbuiltins\nlen\n(S'x'\ntR.";

/// A valid safetensors file that CPython's unpickler also loads, running
/// `payload`. The header is `b'V'` bytes long, so the first byte of its length
/// is the opcode `UNICODE`: it takes everything up to the only newline, which
/// ends the header, and what runs next is the tensor data.
pub fn safetensors_pickle(payload: &[u8]) -> Vec<u8> {
    let tensor = format!(
        r#"{{"a":{{"dtype":"U8","shape":[{bytes}],"data_offsets":[0,{bytes}]}}}}"#,
        bytes = payload.len()
    );
    // JSON allows whitespace after the object.
    let header = format!("{tensor:<85}\n");
    assert_eq!(header.len(), usize::from(b'V'));
    let mut bytes = safetensors(&header, 0);
    bytes.extend_from_slice(payload);
    bytes
}

/// The end-of-central-directory record of an empty ZIP archive.
pub fn zip_end_record() -> Vec<u8> {
    let mut bytes = b"PK\x05\x06".to_vec();
    bytes.resize(22, 0);
    bytes
}

/// GGUF files written field by field, so that each field can be wrong.
pub mod gguf {
    /// The type codes of metadata values.
    pub const U8: i32 = 0;
    pub const U32: i32 = 4;
    pub const I32: i32 = 5;
    pub const F32: i32 = 6;
    pub const BOOL: i32 = 7;
    pub const STRING: i32 = 8;
    pub const ARRAY: i32 = 9;
    pub const U64: i32 = 10;

    #[derive(Clone, Debug)]
    pub enum Value {
        U8(u8),
        U32(u32),
        I32(i32),
        F32(f32),
        Bool(bool),
        U64(u64),
        Str(Vec<u8>),
        /// The element type code and the elements.
        Array(i32, Vec<Value>),
        /// A type code followed by these bytes as they are.
        Raw(i32, Vec<u8>),
    }

    /// A string value.
    pub fn text(value: &str) -> Value {
        Value::Str(value.as_bytes().to_vec())
    }

    /// An array of strings.
    pub fn texts(values: &[&str]) -> Value {
        Value::Array(STRING, values.iter().map(|value| text(value)).collect())
    }

    #[derive(Clone, Debug)]
    pub struct Tensor {
        pub name: Vec<u8>,
        pub dims: Vec<i64>,
        pub type_id: i32,
        pub offset: u64,
    }

    #[derive(Clone, Debug)]
    pub struct Gguf {
        pub version: u32,
        pub big_endian: bool,
        pub kv: Vec<(Vec<u8>, Value)>,
        pub tensors: Vec<Tensor>,
        /// What the header is padded to.
        pub alignment: usize,
        /// The number of data bytes after the padding.
        pub data: usize,
    }

    impl Default for Gguf {
        fn default() -> Self {
            Self {
                version: 3,
                big_endian: false,
                kv: Vec::new(),
                tensors: Vec::new(),
                alignment: 32,
                data: 0,
            }
        }
    }

    impl Gguf {
        pub fn kv(mut self, key: &str, value: Value) -> Self {
            self.kv.push((key.as_bytes().to_vec(), value));
            self
        }

        pub fn tensor(mut self, name: &str, dims: &[i64], type_id: i32, offset: u64) -> Self {
            self.tensors.push(Tensor {
                name: name.as_bytes().to_vec(),
                dims: dims.to_vec(),
                type_id,
                offset,
            });
            self
        }

        pub fn data(mut self, bytes: usize) -> Self {
            self.data = bytes;
            self
        }

        /// Everything up to the end of the tensor descriptions.
        pub fn header(&self) -> Vec<u8> {
            let mut out = Writer {
                bytes: b"GGUF".to_vec(),
                big: self.big_endian,
            };
            out.u32(self.version);
            out.u64(self.tensors.len() as u64);
            out.u64(self.kv.len() as u64);
            for (key, value) in &self.kv {
                out.string(key);
                out.u32(type_of(value) as u32);
                out.value(value);
            }
            for tensor in &self.tensors {
                out.string(&tensor.name);
                out.u32(tensor.dims.len() as u32);
                for &dim in &tensor.dims {
                    out.u64(dim as u64);
                }
                out.u32(tensor.type_id as u32);
                out.u64(tensor.offset);
            }
            out.bytes
        }

        /// The header padded to the alignment, as llama.cpp writes it, then the
        /// data as zeros.
        pub fn build(&self) -> Vec<u8> {
            let mut bytes = self.header();
            let padded = bytes.len().next_multiple_of(self.alignment);
            bytes.resize(padded + self.data, 0);
            bytes
        }
    }

    /// Two tensors, `f32` 4 by 2 and `q4_0` 64, with their data padded.
    pub fn two_tensors() -> Gguf {
        Gguf::default()
            .kv("general.architecture", text("llama"))
            .tensor("token_embd.weight", &[4, 2], 0, 0)
            .tensor("blk.0.attn_q.weight", &[64], 2, 32)
            .data(96)
    }

    fn type_of(value: &Value) -> i32 {
        match value {
            Value::U8(_) => U8,
            Value::U32(_) => U32,
            Value::I32(_) => I32,
            Value::F32(_) => F32,
            Value::Bool(_) => BOOL,
            Value::U64(_) => U64,
            Value::Str(_) => STRING,
            Value::Array(..) => ARRAY,
            Value::Raw(code, _) => *code,
        }
    }

    struct Writer {
        bytes: Vec<u8>,
        big: bool,
    }

    impl Writer {
        fn u32(&mut self, value: u32) {
            let bytes = if self.big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            self.bytes.extend_from_slice(&bytes);
        }

        fn u64(&mut self, value: u64) {
            let bytes = if self.big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            self.bytes.extend_from_slice(&bytes);
        }

        fn string(&mut self, value: &[u8]) {
            self.u64(value.len() as u64);
            self.bytes.extend_from_slice(value);
        }

        fn value(&mut self, value: &Value) {
            match value {
                Value::U8(value) => self.bytes.push(*value),
                Value::Bool(value) => self.bytes.push(u8::from(*value)),
                Value::U32(value) => self.u32(*value),
                Value::I32(value) => self.u32(*value as u32),
                Value::F32(value) => self.u32(value.to_bits()),
                Value::U64(value) => self.u64(*value),
                Value::Str(value) => self.string(value),
                Value::Array(element, values) => {
                    self.u32(*element as u32);
                    self.u64(values.len() as u64);
                    for value in values {
                        self.value(value);
                    }
                }
                Value::Raw(_, bytes) => self.bytes.extend_from_slice(bytes),
            }
        }
    }
}

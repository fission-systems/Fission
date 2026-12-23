//! Little-endian primitives for the trace format, with every length checked
//! against what is actually left so a corrupt file is an error, never an
//! allocation or a panic.

/// Why bytes could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ended inside a value.
    Truncated { wanted: u64, left: u64 },
    /// A length that cannot fit in what remains.
    LengthTooLarge { len: u64, left: u64 },
    /// A byte that is not a valid boolean/option tag.
    BadTag { what: &'static str, value: u8 },
    /// A string that is not UTF-8.
    NotUtf8,
    /// Bytes left over after a value that should have used them all.
    Trailing { left: u64 },
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { wanted, left } => {
                write!(f, "truncated: wanted {wanted} bytes, {left} left")
            }
            Self::LengthTooLarge { len, left } => {
                write!(f, "length {len} exceeds the {left} bytes left")
            }
            Self::BadTag { what, value } => write!(f, "invalid {what} tag {value}"),
            Self::NotUtf8 => f.write_str("string is not UTF-8"),
            Self::Trailing { left } => write!(f, "{left} unexpected trailing bytes"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Append-only encoder.
#[derive(Default)]
pub(crate) struct Enc(pub(crate) Vec<u8>);

impl Enc {
    pub(crate) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub(crate) fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub(crate) fn bytes(&mut self, v: &[u8]) {
        self.u64(v.len() as u64);
        self.0.extend_from_slice(v);
    }
    pub(crate) fn str(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }
}

/// Bounds-checked decoder over a byte slice.
pub(crate) struct Dec<'a> {
    rest: &'a [u8],
}

impl<'a> Dec<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) fn left(&self) -> u64 {
        self.rest.len() as u64
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.rest.len() < n {
            return Err(DecodeError::Truncated {
                wanted: n as u64,
                left: self.left(),
            });
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn bool(&mut self, what: &'static str) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(DecodeError::BadTag { what, value }),
        }
    }

    pub(crate) fn u64(&mut self) -> Result<u64, DecodeError> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }

    /// A length-prefixed run of bytes; the length is checked before use.
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.u64()?;
        if len > self.left() {
            return Err(DecodeError::LengthTooLarge {
                len,
                left: self.left(),
            });
        }
        self.take(len as usize)
    }

    pub(crate) fn str(&mut self) -> Result<String, DecodeError> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| DecodeError::NotUtf8)
    }

    /// An element count, rejected if even one byte per element would not fit.
    pub(crate) fn count(&mut self) -> Result<usize, DecodeError> {
        let n = self.u64()?;
        if n > self.left() {
            return Err(DecodeError::LengthTooLarge {
                len: n,
                left: self.left(),
            });
        }
        Ok(n as usize)
    }

    pub(crate) fn finish(self) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Trailing { left: self.left() })
        }
    }
}

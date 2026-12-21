//! Pure-Rust GDB Remote Serial Protocol (RSP) packet codec.
//!
//! No I/O and no `unsafe`. All parsing fails closed on truncated frames,
//! invalid hex digits, bad checksums, or malformed run-length escapes.

/// Bytes that must be escaped in binary RSP payloads (`X` packet).
const ESCAPE_BYTE: u8 = b'}';
const ESCAPE_XOR: u8 = 0x20;
const RLE_MARKER: u8 = b'*';

/// Compute the 8-bit modulo-256 RSP checksum of `payload`.
pub fn checksum(payload: &[u8]) -> u8 {
    payload.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// Frame `payload` as `$<payload>#<xx>`.
pub fn encode_packet(payload: &[u8]) -> Vec<u8> {
    let sum = checksum(payload);
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(b'$');
    out.extend_from_slice(payload);
    out.push(b'#');
    out.push(hex_nibble(sum >> 4));
    out.push(hex_nibble(sum & 0x0f));
    out
}

/// Escape `#`, `$`, `}`, and `*` for binary RSP payloads such as `X`.
pub fn escape_binary(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        if matches!(b, b'#' | b'$' | b'}' | b'*') {
            out.push(ESCAPE_BYTE);
            out.push(b ^ ESCAPE_XOR);
        } else {
            out.push(b);
        }
    }
    out
}

/// Reverse binary escaping (`}` followed by `b ^ 0x20`).
pub fn unescape_binary(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if b == ESCAPE_BYTE {
            i += 1;
            let escaped = *data
                .get(i)
                .ok_or_else(|| "truncated escape sequence in RSP payload".to_string())?;
            out.push(escaped ^ ESCAPE_XOR);
        } else {
            out.push(b);
        }
        i += 1;
    }
    Ok(out)
}

/// Expand GDB RSP run-length encoding (`<prev>*<repeat>`).
///
/// The repeat count byte `c` represents `c - 29` additional copies of `<prev>`.
/// Per the RSP specification, `c` must be in `32..=126` (count `3..=97`), and
/// `#` (35) / `$` (36) cannot appear as raw repeat counts in valid packets.
pub fn decode_rle(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if b == RLE_MARKER {
            let prev = *out
                .last()
                .ok_or_else(|| "RSP run-length marker '*' before any byte".to_string())?;
            i += 1;
            let count_byte = *data
                .get(i)
                .ok_or_else(|| "truncated RSP run-length repeat count".to_string())?;
            if !(32..=126).contains(&count_byte) {
                return Err(format!(
                    "invalid RSP run-length repeat byte: 0x{count_byte:02x}"
                ));
            }
            let repeat = usize::from(count_byte - 29);
            // Cap expansion per marker so tiny malformed packets cannot blow memory.
            out.reserve(repeat);
            for _ in 0..repeat {
                out.push(prev);
            }
        } else {
            out.push(b);
        }
        i += 1;
    }
    Ok(out)
}

/// Parse one framed RSP packet from the front of `buf`.
///
/// Leading ACK/NACK (`+`/`-`) bytes and stray pre-`$` bytes are skipped.
/// Returns:
/// - `Ok(None)` when more bytes are needed from the stream;
/// - `Ok(Some((payload, consumed)))` with raw un-expanded payload and total
///   bytes consumed from `buf`;
/// - `Err(_)` on invalid checksum hex or checksum mismatch.
pub fn parse_packet_frame(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>, String> {
    let Some(start) = buf.iter().position(|&b| b == b'$') else {
        return Ok(None);
    };
    let rest = &buf[start + 1..];
    let Some(hash_rel) = rest.iter().position(|&b| b == b'#') else {
        return Ok(None);
    };
    let needed = start + 1 + hash_rel + 3;
    if buf.len() < needed {
        return Ok(None);
    }

    let payload = &rest[..hash_rel];
    let hi = from_hex_byte(buf[start + 1 + hash_rel + 1])?;
    let lo = from_hex_byte(buf[start + 1 + hash_rel + 2])?;
    let expected = (hi << 4) | lo;
    let actual = checksum(payload);
    if actual != expected {
        return Err(format!(
            "RSP checksum mismatch: expected #{expected:02x}, got #{actual:02x}"
        ));
    }

    Ok(Some((payload.to_vec(), needed)))
}

/// Encode bytes as lowercase hex.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(hex_nibble(b >> 4) as char);
        out.push(hex_nibble(b & 0x0f) as char);
    }
    out
}

/// Decode an even-length ASCII hex slice into bytes.
pub fn decode_hex(hex: &[u8]) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err(format!("odd-length hex string ({} bytes)", hex.len()));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.chunks_exact(2) {
        let hi = from_hex_byte(pair[0])?;
        let lo = from_hex_byte(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decode a hex reply in which a stub may report bytes it cannot read as `xx`.
///
/// `g` replies use `xx` for an unavailable register byte; the entry is `None`
/// so the available bytes around it still decode.
pub fn decode_hex_with_unavailable(hex: &[u8]) -> Result<Vec<Option<u8>>, String> {
    if hex.len() % 2 != 0 {
        return Err(format!("odd-length hex payload ({} chars)", hex.len()));
    }
    hex.chunks_exact(2)
        .map(|pair| {
            if pair.eq_ignore_ascii_case(b"xx") {
                return Ok(None);
            }
            Ok(Some(
                (from_hex_byte(pair[0])? << 4) | from_hex_byte(pair[1])?,
            ))
        })
        .collect()
}

/// Parse an unsigned hex integer (optional `0x` prefix).
pub fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let trimmed = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or_else(|| s.trim());
    if trimmed.is_empty() {
        return Err("empty hex integer".to_string());
    }
    u64::from_str_radix(trimmed, 16).map_err(|e| format!("invalid hex integer `{s}`: {e}"))
}

/// Parse a GDB error reply (`E<xx>` or `E.<message>`).
pub fn parse_error_reply(payload: &[u8]) -> Option<String> {
    if payload.first() != Some(&b'E') || payload.len() < 2 {
        return None;
    }
    let rest = &payload[1..];
    if rest.starts_with(b".") || (rest.len() == 2 && rest.iter().all(|b| b.is_ascii_hexdigit())) {
        return Some(String::from_utf8_lossy(payload).into_owned());
    }
    None
}

/// A parsed RSP stop reply (`T`, `S`, `W`, `X`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReply {
    /// Target stopped with a signal/trap.
    Signal {
        signal: u8,
        thread: Option<u32>,
        watchpoint: Option<WatchpointStop>,
        software_break: bool,
        hardware_break: bool,
        raw: String,
    },
    /// Target exited cleanly with `code`.
    Exited { code: u32 },
    /// Target terminated by `signal`.
    Terminated { signal: u8 },
}

/// Watchpoint detail carried inside a `T` stop reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchpointStop {
    pub address: u64,
    pub write: bool,
}

/// Parse a stop-reply payload (`T`, `S`, `W`, or `X`).
pub fn parse_stop_reply(payload: &[u8]) -> Result<StopReply, String> {
    let text =
        std::str::from_utf8(payload).map_err(|e| format!("non-UTF-8 RSP stop reply: {e}"))?;
    let (kind, rest) = text
        .split_at_checked(1)
        .ok_or_else(|| "empty RSP stop reply".to_string())?;

    match kind {
        "S" => {
            let signal = parse_hex_u8(rest)?;
            Ok(StopReply::Signal {
                signal,
                thread: None,
                watchpoint: None,
                software_break: false,
                hardware_break: false,
                raw: text.to_string(),
            })
        }
        "T" => {
            // The two signal digits are sliced with `get`, never `[..2]`: the
            // reply is peer-controlled UTF-8 and `T0é` puts byte 2 inside a
            // character.
            let (Some(sig_hex), Some(tail)) = (rest.get(..2), rest.get(2..)) else {
                return Err(format!("truncated RSP T stop reply: `{text}`"));
            };
            let signal = parse_hex_u8(sig_hex)?;
            let mut thread = None;
            let mut watchpoint = None;
            let mut software_break = false;
            let mut hardware_break = false;

            for pair in tail.split(';') {
                if pair.is_empty() {
                    continue;
                }
                let Some((key, value)) = pair.split_once(':') else {
                    continue;
                };
                match key {
                    "thread" => {
                        thread = Some(parse_thread_id(value)?);
                    }
                    "swbreak" => software_break = true,
                    "hwbreak" => hardware_break = true,
                    "watch" => {
                        watchpoint = Some(WatchpointStop {
                            address: parse_hex_u64(value)?,
                            write: true,
                        });
                    }
                    "awatch" => {
                        watchpoint = Some(WatchpointStop {
                            address: parse_hex_u64(value)?,
                            write: true,
                        });
                    }
                    "rwatch" => {
                        watchpoint = Some(WatchpointStop {
                            address: parse_hex_u64(value)?,
                            write: false,
                        });
                    }
                    _ => {}
                }
            }

            Ok(StopReply::Signal {
                signal,
                thread,
                watchpoint,
                software_break,
                hardware_break,
                raw: text.to_string(),
            })
        }
        "W" => {
            let code = parse_hex_u64(rest)? as u32;
            Ok(StopReply::Exited { code })
        }
        "X" => {
            let sig_hex = rest.split(';').next().unwrap_or(rest);
            let signal = parse_hex_u8(sig_hex)?;
            Ok(StopReply::Terminated { signal })
        }
        _ => Err(format!("unexpected RSP stop reply: `{text}`")),
    }
}

/// Parse a GDB thread ID (supports plain hex `<tid>` and multiprocess `p<pid>.<tid>`).
pub fn parse_thread_id(s: &str) -> Result<u32, String> {
    let trimmed = s.trim();
    let tid_hex = if let Some(rest) = trimmed.strip_prefix('p') {
        rest.split_once('.').map(|(_, tid)| tid).unwrap_or(rest)
    } else {
        trimmed
    };
    if tid_hex == "-1" || tid_hex == "0" {
        return Ok(0);
    }
    let val = parse_hex_u64(tid_hex)?;
    u32::try_from(val).map_err(|_| format!("thread id out of u32 range: `{s}`"))
}

/// Parse a `qfThreadInfo`/`qsThreadInfo` reply (`m<id>,<id>,...` or `l`).
pub fn parse_thread_list(payload: &[u8]) -> Result<Option<Vec<u32>>, String> {
    if payload == b"l" || payload.is_empty() {
        return Ok(None);
    }
    let text =
        std::str::from_utf8(payload).map_err(|e| format!("non-UTF-8 thread list reply: {e}"))?;
    let Some(rest) = text.strip_prefix('m') else {
        return Err(format!("unexpected thread list reply: `{text}`"));
    };
    let mut ids = Vec::new();
    for entry in rest.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let id = parse_thread_id(entry)?;
        if id != 0 {
            ids.push(id);
        }
    }
    Ok(Some(ids))
}

/// Parse a `qSupported` reply into `(packet_size, supports_no_ack, supports_xml, supports_vcont)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SupportedFeatures {
    pub packet_size: Option<usize>,
    pub no_ack_mode: bool,
    pub qxfer_features_read: bool,
    pub binary_write: bool,
    pub vcont: bool,
}

pub fn parse_qsupported(payload: &[u8]) -> SupportedFeatures {
    let mut features = SupportedFeatures {
        binary_write: true,
        ..Default::default()
    };
    let Ok(text) = std::str::from_utf8(payload) else {
        return features;
    };
    for token in text.split(';') {
        let token = token.trim();
        if let Some(val) = token.strip_prefix("PacketSize=") {
            if let Ok(n) = usize::from_str_radix(val.trim(), 16)
                && n >= 16
            {
                features.packet_size = Some(n);
            }
        } else if token == "QStartNoAckMode+" {
            features.no_ack_mode = true;
        } else if token == "qXfer:features:read+" {
            features.qxfer_features_read = true;
        } else if token == "X-" {
            features.binary_write = false;
        } else if token.starts_with("vContSupported+") {
            features.vcont = true;
        }
    }
    features
}

fn hex_nibble(n: u8) -> u8 {
    match n & 0x0f {
        0..=9 => b'0' + (n & 0x0f),
        10..=15 => b'a' + ((n & 0x0f) - 10),
        _ => unreachable!(),
    }
}

fn from_hex_byte(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(10 + (b - b'a')),
        b'A'..=b'F' => Ok(10 + (b - b'A')),
        _ => Err(format!("invalid hex digit byte: 0x{b:02x}")),
    }
}

fn parse_hex_u8(s: &str) -> Result<u8, String> {
    let val = parse_hex_u64(s)?;
    u8::try_from(val).map_err(|_| format!("hex byte out of range: `{s}`"))
}

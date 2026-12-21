//! Stream transport for the GDB Remote Serial Protocol (RSP).
//!
//! Uses only `std::net` (TCP and Unix domain sockets) plus a trait seam for
//! deterministic in-process fake-stub tests. No `unsafe`.

use super::protocol::{StopReply, decode_rle, encode_packet, parse_packet_frame, parse_stop_reply};
use fission_core::Result as FissionResult;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const MAX_RETRIES: usize = 3;
const MAX_XFER_CHUNKS: usize = 256;
const MAX_XFER_BYTES: usize = 1024 * 1024;
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Most bytes held while waiting for one complete frame or ACK. A peer that
/// keeps sending without ever finishing a packet is cut off here instead of
/// growing `read_buf` until memory runs out.
const MAX_BUFFERED_BYTES: usize = 4 * 1024 * 1024;

/// Parsed target endpoint for [`super::GdbRemoteBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GdbRemoteTarget {
    /// TCP endpoint (`gdb-remote://host:port`).
    Tcp { host: String, port: u16 },
    /// Unix domain socket endpoint (`gdb-remote+unix:///path/to/sock`).
    Unix { path: PathBuf },
}

impl GdbRemoteTarget {
    /// Parse a target URL according to ADR 0025 §4.
    ///
    /// Supported forms:
    /// - `gdb-remote://host:port`
    /// - `gdb-remote://[ipv6]:port`
    /// - `gdb-remote+unix:///path/to/socket`
    pub fn parse_url(url: &str) -> FissionResult<Self> {
        let trimmed = url.trim();
        if let Some(rest) = trimmed.strip_prefix("gdb-remote+unix://") {
            if rest.is_empty() {
                return Err(fission_core::err!(
                    debug,
                    "gdb-remote+unix URL is missing a socket path: `{url}`"
                ));
            }
            return Ok(Self::Unix {
                path: PathBuf::from(rest),
            });
        }
        let Some(rest) = trimmed.strip_prefix("gdb-remote://") else {
            return Err(fission_core::err!(
                debug,
                "unsupported gdb-remote URL scheme `{url}` (expected `gdb-remote://host:port` or `gdb-remote+unix:///path`)"
            ));
        };
        let (host, port_str) = if let Some(bracketed) = rest.strip_prefix('[') {
            let Some((h, after)) = bracketed.split_once("]:") else {
                return Err(fission_core::err!(
                    debug,
                    "invalid IPv6 gdb-remote URL `{url}` (expected `gdb-remote://[host]:port`)"
                ));
            };
            (h, after)
        } else {
            let Some((h, p)) = rest.rsplit_once(':') else {
                return Err(fission_core::err!(
                    debug,
                    "gdb-remote URL is missing `:port`: `{url}`"
                ));
            };
            (h, p)
        };
        if host.is_empty() {
            return Err(fission_core::err!(
                debug,
                "gdb-remote URL is missing host: `{url}`"
            ));
        }
        let port = port_str.parse::<u16>().map_err(|e| {
            fission_core::err!(debug, "invalid port in gdb-remote URL `{url}`: {e}")
        })?;
        if port == 0 {
            return Err(fission_core::err!(
                debug,
                "port must be non-zero in gdb-remote URL `{url}`"
            ));
        }
        Ok(Self::Tcp {
            host: host.to_string(),
            port,
        })
    }

    /// Human-readable label for diagnostics and logs.
    pub fn display_label(&self) -> String {
        match self {
            Self::Tcp { host, port } => format!("gdb-remote://{host}:{port}"),
            Self::Unix { path } => format!("gdb-remote+unix://{}", path.display()),
        }
    }
}

/// Abstract bidirectional byte stream with configurable read timeouts.
pub trait RspStream: Read + Write + Send {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()>;
}

impl RspStream for TcpStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
}

#[cfg(unix)]
impl RspStream for std::os::unix::net::UnixStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        std::os::unix::net::UnixStream::set_read_timeout(self, timeout)
    }
}

/// Stateful packet transport over an [`RspStream`].
pub struct GdbRemoteTransport {
    stream: Box<dyn RspStream>,
    read_buf: Vec<u8>,
    no_ack_mode: bool,
    pending_output: Vec<Vec<u8>>,
}

impl GdbRemoteTransport {
    /// Wrap an already-connected stream.
    pub fn new(stream: Box<dyn RspStream>) -> Self {
        Self {
            stream,
            read_buf: Vec::new(),
            no_ack_mode: false,
            pending_output: Vec::new(),
        }
    }

    /// Open a TCP or Unix socket connection to `target`.
    pub fn connect(target: &GdbRemoteTarget) -> FissionResult<Self> {
        let stream: Box<dyn RspStream> = match target {
            GdbRemoteTarget::Tcp { host, port } => {
                let tcp = TcpStream::connect((host.as_str(), *port)).map_err(|e| {
                    fission_core::err!(debug, "failed to connect to {host}:{port}: {e}")
                })?;
                let _ = tcp.set_nodelay(true);
                tcp.set_read_timeout(Some(DEFAULT_READ_TIMEOUT))
                    .map_err(|e| {
                        fission_core::err!(debug, "failed to set socket read timeout: {e}")
                    })?;
                Box::new(tcp)
            }
            #[cfg(unix)]
            GdbRemoteTarget::Unix { path } => {
                let unix = std::os::unix::net::UnixStream::connect(path).map_err(|e| {
                    fission_core::err!(
                        debug,
                        "failed to connect to unix socket `{}`: {e}",
                        path.display()
                    )
                })?;
                unix.set_read_timeout(Some(DEFAULT_READ_TIMEOUT))
                    .map_err(|e| {
                        fission_core::err!(debug, "failed to set socket read timeout: {e}")
                    })?;
                Box::new(unix)
            }
            #[cfg(not(unix))]
            GdbRemoteTarget::Unix { path } => {
                return Err(fission_core::err!(
                    debug,
                    "gdb-remote+unix sockets are not supported on this platform (`{}`)",
                    path.display()
                ));
            }
        };
        Ok(Self::new(stream))
    }

    /// Whether `QStartNoAckMode` has been negotiated.
    pub fn no_ack_mode(&self) -> bool {
        self.no_ack_mode
    }

    /// Mark no-ACK mode active after `QStartNoAckMode` returned `OK`.
    pub fn enable_no_ack_mode(&mut self) {
        self.no_ack_mode = true;
    }

    /// Drain console output payloads (`O<hex>`) received before/between replies.
    pub fn drain_output(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.pending_output)
    }

    /// Send a packet without waiting for a response (used for `c`/`s`/`vCont`/`k`/`D`).
    pub fn send_packet_no_reply(&mut self, payload: &[u8]) -> FissionResult<()> {
        let framed = encode_packet(payload);
        for attempt in 0..=MAX_RETRIES {
            self.write_all(&framed)?;
            if self.no_ack_mode {
                return Ok(());
            }
            if self.wait_for_ack()? {
                return Ok(());
            }
            if attempt == MAX_RETRIES {
                return Err(fission_core::err!(
                    debug,
                    "RSP peer repeatedly NACKed packet after {MAX_RETRIES} retries"
                ));
            }
        }
        Ok(())
    }

    /// Send a command packet and return its RLE-expanded reply payload.
    pub fn send_command(&mut self, payload: &[u8]) -> FissionResult<Vec<u8>> {
        self.send_packet_no_reply(payload)?;
        self.stream
            .set_read_timeout(Some(DEFAULT_READ_TIMEOUT))
            .map_err(|e| fission_core::err!(debug, "failed to set read timeout: {e}"))?;
        // A command's reply can be preceded by any number of `O<hex>` console
        // packets (`qRcmd` output, for one). They are queued for
        // `drain_output`, and the first non-console packet is the reply.
        let deadline = Instant::now() + DEFAULT_READ_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let raw = self
                .read_packet(remaining)?
                .ok_or_else(|| fission_core::err!(debug, "timed out waiting for RSP reply"))?;
            match console_output(&raw) {
                Some(bytes) => self.pending_output.push(bytes),
                None => return Ok(raw),
            }
        }
    }

    /// Wait up to `timeout_ms` for a stop reply (`T`/`S`/`W`/`X`), queueing any `O` output packets.
    pub fn read_stop_reply(&mut self, timeout_ms: u32) -> FissionResult<Option<StopReply>> {
        let timeout = Duration::from_millis(u64::from(timeout_ms));
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Some(payload) = self.read_packet(remaining)? else {
                return Ok(None);
            };
            if let Some(bytes) = console_output(&payload) {
                self.pending_output.push(bytes);
                if remaining.is_zero() {
                    return Ok(None);
                }
                continue;
            }
            let stop = parse_stop_reply(&payload).map_err(|e| fission_core::err!(debug, "{e}"))?;
            return Ok(Some(stop));
        }
    }

    /// Send a Ctrl-C (`0x03`) interrupt byte.
    pub fn interrupt(&mut self) -> FissionResult<()> {
        self.write_all(&[0x03])
    }

    /// Read a `qXfer:features:read:<annex>` document in bounded chunks.
    pub fn xfer_read(&mut self, annex: &str, chunk_size: usize) -> FissionResult<Option<Vec<u8>>> {
        let step = chunk_size.clamp(64, 0x4000);
        let mut offset = 0usize;
        let mut out = Vec::new();
        for _ in 0..MAX_XFER_CHUNKS {
            let cmd = format!("qXfer:features:read:{annex}:{offset:x},{step:x}");
            let reply = self.send_command(cmd.as_bytes())?;
            if reply.is_empty() || reply.starts_with(b"E") {
                return if offset == 0 {
                    Ok(None)
                } else {
                    Err(fission_core::err!(
                        debug,
                        "qXfer read failed for `{annex}` at offset 0x{offset:x}: `{}`",
                        String::from_utf8_lossy(&reply)
                    ))
                };
            }
            let tag = reply[0];
            let chunk = &reply[1..];
            if out.len().saturating_add(chunk.len()) > MAX_XFER_BYTES {
                return Err(fission_core::err!(
                    debug,
                    "qXfer document `{annex}` exceeded {MAX_XFER_BYTES} bytes"
                ));
            }
            out.extend_from_slice(chunk);
            offset = offset.saturating_add(chunk.len());
            match tag {
                b'l' => return Ok(Some(out)),
                b'm' => {
                    if chunk.is_empty() {
                        return Err(fission_core::err!(
                            debug,
                            "qXfer stub returned empty `m` chunk for `{annex}`"
                        ));
                    }
                }
                other => {
                    return Err(fission_core::err!(
                        debug,
                        "unexpected qXfer prefix byte 0x{other:02x} for `{annex}`"
                    ));
                }
            }
        }
        Err(fission_core::err!(
            debug,
            "qXfer read for `{annex}` exceeded {MAX_XFER_CHUNKS} chunks"
        ))
    }

    fn write_all(&mut self, bytes: &[u8]) -> FissionResult<()> {
        self.stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush())
            .map_err(|e| fission_core::err!(debug, "RSP write error: {e}"))
    }

    fn wait_for_ack(&mut self) -> FissionResult<bool> {
        let deadline = Instant::now() + DEFAULT_READ_TIMEOUT;
        loop {
            if let Some(pos) = self.read_buf.iter().position(|&b| matches!(b, b'+' | b'-')) {
                let ack = self.read_buf[pos];
                self.read_buf.drain(..=pos);
                return Ok(ack == b'+');
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            // Bytes that are not an ACK keep arriving without ending the wait,
            // so the deadline is checked here as well as by the socket.
            if remaining.is_zero() || !self.fill_buf(remaining)? {
                return Err(fission_core::err!(debug, "timed out waiting for RSP ACK"));
            }
        }
    }

    fn read_packet(&mut self, timeout: Duration) -> FissionResult<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        // A zero timeout still polls the socket once (`fill_buf` waits 1 ms).
        let mut polled = false;
        for _ in 0..=MAX_RETRIES {
            loop {
                match parse_packet_frame(&self.read_buf) {
                    Ok(Some((raw, consumed))) => {
                        self.read_buf.drain(..consumed);
                        if !self.no_ack_mode {
                            let _ = self.write_all(b"+");
                        }
                        let expanded =
                            decode_rle(&raw).map_err(|e| fission_core::err!(debug, "{e}"))?;
                        return Ok(Some(expanded));
                    }
                    Ok(None) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        // Data that never completes a frame must not outlive
                        // the deadline: a successful read would otherwise keep
                        // this loop alive indefinitely.
                        if polled && remaining.is_zero() {
                            return Ok(None);
                        }
                        polled = true;
                        if !self.fill_buf(remaining)? {
                            return Ok(None);
                        }
                    }
                    Err(err) => {
                        // Drop through the offending frame end when possible and NACK.
                        if let Some(pos) = self.read_buf.iter().position(|&b| b == b'#') {
                            let drop_to = (pos + 3).min(self.read_buf.len());
                            self.read_buf.drain(..drop_to);
                        } else {
                            self.read_buf.clear();
                        }
                        if !self.no_ack_mode {
                            let _ = self.write_all(b"-");
                            break;
                        }
                        return Err(fission_core::err!(debug, "{err}"));
                    }
                }
            }
        }
        Err(fission_core::err!(
            debug,
            "RSP packet failed checksum verification after {MAX_RETRIES} retries"
        ))
    }

    fn fill_buf(&mut self, timeout: Duration) -> FissionResult<bool> {
        let effective = if timeout.is_zero() {
            Duration::from_millis(1)
        } else {
            timeout
        };
        self.stream
            .set_read_timeout(Some(effective))
            .map_err(|e| fission_core::err!(debug, "failed to set read timeout: {e}"))?;
        let mut chunk = [0u8; 4096];
        match self.stream.read(&mut chunk) {
            Ok(0) => Err(fission_core::err!(debug, "RSP peer closed the connection")),
            Ok(n) => {
                if self.read_buf.len().saturating_add(n) > MAX_BUFFERED_BYTES {
                    self.read_buf.clear();
                    return Err(fission_core::err!(
                        debug,
                        "RSP peer sent more than {MAX_BUFFERED_BYTES} bytes without a complete packet"
                    ));
                }
                self.read_buf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(false),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(true),
            Err(e) => Err(fission_core::err!(debug, "RSP read error: {e}")),
        }
    }
}

/// The bytes of a console-output packet (`O<hex>`), or `None` for any other
/// payload. `OK` is a reply, not output: console packets are `O` followed by
/// a non-empty, even-length hex string.
fn console_output(payload: &[u8]) -> Option<Vec<u8>> {
    let hex = payload.strip_prefix(b"O")?;
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    super::protocol::decode_hex(hex).ok()
}

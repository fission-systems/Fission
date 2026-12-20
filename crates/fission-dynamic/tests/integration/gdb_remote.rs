//! Integration tests for `GdbRemoteBackend` against an in-process fake RSP stub
//! over loopback TCP (no external QEMU/gdbserver required).

use fission_dynamic::debug::gdb_remote::protocol::{
    decode_hex, encode_hex, encode_packet, parse_packet_frame, unescape_binary,
};
use fission_dynamic::debug::timeline::Timeline;
use fission_dynamic::debug::types::MemoryBpKind;
use fission_dynamic::debug::{
    BackendAvailability, CapabilityReason, DebugBackendKind, DebugEvent, DebugOperation,
    ExecutionBackend, GdbRemoteBackend, GdbRemoteTarget, OperationSupport,
};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

const ROOT_X64_XML: &str = r#"<?xml version="1.0"?>
<target version="1.0">
  <architecture>i386:x86-64</architecture>
  <osabi>GNU/Linux</osabi>
  <xi:include href="core.xml"/>
</target>"#;

const CORE_X64_XML: &str = r#"<feature name="org.gnu.gdb.i386.core">
  <reg name="rax" bitsize="64" regnum="0" group="general"/>
  <reg name="rsp" bitsize="64" regnum="7" group="general"/>
  <reg name="rip" bitsize="64" regnum="16" group="general"/>
  <reg name="xmm0" bitsize="128" regnum="40" group="vector"/>
</feature>"#;

const AARCH64_XML: &str = r#"<?xml version="1.0"?>
<target version="1.0">
  <architecture>aarch64</architecture>
  <reg name="x0" bitsize="64" regnum="0"/>
  <reg name="sp" bitsize="64" regnum="31"/>
  <reg name="pc" bitsize="64" regnum="32"/>
</target>"#;

struct FakeStubConfig {
    root_xml: &'static str,
    fragments: BTreeMap<&'static str, &'static str>,
    supports_binary_write: bool,
    corrupt_memory_checksum: bool,
    fail_memory_read: bool,
    no_ack: bool,
    stop_sequence: Vec<Vec<u8>>,
    regs_bytes: Vec<u8>,
}

impl FakeStubConfig {
    fn x64_default() -> Self {
        let mut fragments = BTreeMap::new();
        fragments.insert("core.xml", CORE_X64_XML);
        let mut regs = Vec::new();
        regs.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes()); // rax
        regs.extend_from_slice(&0x7fff_0000_1000u64.to_le_bytes()); // rsp
        regs.extend_from_slice(&0x401000u64.to_le_bytes()); // rip
        regs.extend_from_slice(&[0xaa; 16]); // xmm0
        Self {
            root_xml: ROOT_X64_XML,
            fragments,
            supports_binary_write: true,
            corrupt_memory_checksum: false,
            fail_memory_read: false,
            no_ack: true,
            stop_sequence: vec![
                // Console output before breakpoint hit.
                b"O4869210a".to_vec(),
                b"T05swbreak:;thread:1;".to_vec(),
                b"T05watch:5000;thread:2;".to_vec(),
                b"T05thread:2;".to_vec(),
                b"W07".to_vec(),
            ],
            regs_bytes: regs,
        }
    }
}

fn spawn_fake_stub(cfg: FakeStubConfig) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let url = format!("gdb-remote://127.0.0.1:{}", addr.port());

    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let _ = sock.set_nodelay(true);
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut no_ack = false;
        let mut mem: BTreeMap<u64, u8> = BTreeMap::new();
        for (i, b) in (0x1000u64..0x1080).enumerate() {
            mem.insert(b, (i as u8).wrapping_mul(3));
        }
        let mut regs_bytes = cfg.regs_bytes;
        let mut stop_idx = 0usize;
        let mut thread_page = 0usize;

        let send = |s: &mut std::net::TcpStream, payload: &[u8], corrupt: bool| {
            let mut framed = encode_packet(payload);
            if corrupt {
                let last = framed.len() - 1;
                framed[last] = if framed[last] == b'0' { b'1' } else { b'0' };
            }
            let _ = s.write_all(&framed);
            let _ = s.flush();
        };

        loop {
            while let Ok(Some((payload, consumed))) = parse_packet_frame(&buf) {
                buf.drain(..consumed);
                if !no_ack {
                    let _ = sock.write_all(b"+");
                    let _ = sock.flush();
                }

                let text = String::from_utf8_lossy(&payload).into_owned();
                if text.starts_with("qSupported") {
                    let x_flag = if cfg.supports_binary_write { "" } else { ";X-" };
                    let ack_flag = if cfg.no_ack { ";QStartNoAckMode+" } else { "" };
                    let reply = format!(
                        "PacketSize=400{ack_flag};qXfer:features:read+;vContSupported+{x_flag}"
                    );
                    send(&mut sock, reply.as_bytes(), false);
                } else if text == "QStartNoAckMode" {
                    send(&mut sock, b"OK", false);
                    no_ack = true;
                } else if let Some(rest) = text.strip_prefix("qXfer:features:read:") {
                    let Some((annex, range)) = rest.split_once(':') else {
                        send(&mut sock, b"E01", false);
                        continue;
                    };
                    let doc = if annex == "target.xml" {
                        Some(cfg.root_xml)
                    } else {
                        cfg.fragments.get(annex).copied()
                    };
                    let Some(xml) = doc else {
                        send(&mut sock, b"", false);
                        continue;
                    };
                    let (off_s, len_s) = range.split_once(',').unwrap_or(("0", "400"));
                    let off = usize::from_str_radix(off_s, 16).unwrap_or(0);
                    let len = usize::from_str_radix(len_s, 16).unwrap_or(xml.len());
                    let bytes = xml.as_bytes();
                    if off >= bytes.len() {
                        send(&mut sock, b"l", false);
                    } else {
                        let end = (off + len).min(bytes.len());
                        let tag = if end < bytes.len() { b'm' } else { b'l' };
                        let mut reply = Vec::with_capacity(1 + end - off);
                        reply.push(tag);
                        reply.extend_from_slice(&bytes[off..end]);
                        send(&mut sock, &reply, false);
                    }
                } else if text == "?" {
                    send(&mut sock, b"T05thread:1;", false);
                } else if text == "qfThreadInfo" {
                    thread_page = 1;
                    send(&mut sock, b"m1", false);
                } else if text == "qsThreadInfo" {
                    if thread_page == 1 {
                        thread_page = 2;
                        send(&mut sock, b"m2", false);
                    } else {
                        send(&mut sock, b"l", false);
                    }
                } else if text.starts_with("Hg") || text.starts_with("Hc") {
                    send(&mut sock, b"OK", false);
                } else if text == "g" {
                    send(&mut sock, encode_hex(&regs_bytes).as_bytes(), false);
                } else if let Some(rest) = text.strip_prefix('P') {
                    let (num_s, val_s) = rest.split_once('=').unwrap();
                    let regnum = u32::from_str_radix(num_s, 16).unwrap();
                    let val = decode_hex(val_s.as_bytes()).unwrap();
                    if regnum == 0 && val.len() == 8 {
                        regs_bytes[0..8].copy_from_slice(&val);
                    } else if regnum == 16 && val.len() == 8 {
                        regs_bytes[16..24].copy_from_slice(&val);
                    }
                    send(&mut sock, b"OK", false);
                } else if let Some(rest) = text.strip_prefix('m') {
                    if cfg.fail_memory_read {
                        send(&mut sock, b"E01", false);
                        continue;
                    }
                    let (addr_s, len_s) = rest.split_once(',').unwrap();
                    let addr = u64::from_str_radix(addr_s, 16).unwrap();
                    let len = usize::from_str_radix(len_s, 16).unwrap();
                    let bytes: Vec<u8> = (0..len)
                        .map(|i| *mem.get(&(addr + i as u64)).unwrap_or(&0))
                        .collect();
                    send(
                        &mut sock,
                        encode_hex(&bytes).as_bytes(),
                        cfg.corrupt_memory_checksum,
                    );
                } else if payload.starts_with(b"X") {
                    if !cfg.supports_binary_write {
                        send(&mut sock, b"", false);
                        continue;
                    }
                    let colon = payload.iter().position(|&b| b == b':').unwrap();
                    let header = std::str::from_utf8(&payload[1..colon]).unwrap();
                    let (addr_s, _) = header.split_once(',').unwrap();
                    let addr = u64::from_str_radix(addr_s, 16).unwrap();
                    let raw = unescape_binary(&payload[colon + 1..]).unwrap();
                    for (i, b) in raw.into_iter().enumerate() {
                        mem.insert(addr + i as u64, b);
                    }
                    send(&mut sock, b"OK", false);
                } else if let Some(rest) = text.strip_prefix('M') {
                    let (header, hex) = rest.split_once(':').unwrap();
                    let (addr_s, _) = header.split_once(',').unwrap();
                    let addr = u64::from_str_radix(addr_s, 16).unwrap();
                    let raw = decode_hex(hex.as_bytes()).unwrap();
                    for (i, b) in raw.into_iter().enumerate() {
                        mem.insert(addr + i as u64, b);
                    }
                    send(&mut sock, b"OK", false);
                } else if text.starts_with("Z0,")
                    || text.starts_with("z0,")
                    || text.starts_with("Z2,")
                    || text.starts_with("z2,")
                {
                    send(&mut sock, b"OK", false);
                } else if text.starts_with("vCont;c") || text.starts_with("vCont;s") {
                    while stop_idx < cfg.stop_sequence.len() {
                        let pkt = cfg.stop_sequence[stop_idx].clone();
                        stop_idx += 1;
                        let is_output = pkt.starts_with(b"O");
                        send(&mut sock, &pkt, false);
                        if !is_output {
                            break;
                        }
                    }
                } else if text == "D" {
                    send(&mut sock, b"OK", false);
                    return;
                } else if text == "k" {
                    return;
                } else {
                    send(&mut sock, b"", false);
                }
            }

            match sock.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    });

    (url, handle)
}

#[test]
fn full_rsp_session_over_loopback_tcp() {
    let (url, stub) = spawn_fake_stub(FakeStubConfig::x64_default());
    let mut backend = GdbRemoteBackend::new();
    let timeline = Arc::new(Mutex::new(Timeline::new()));
    timeline.lock().unwrap().start_recording();
    backend.set_timeline(timeline.clone());

    backend.connect_url(&url).expect("connect to fake stub");
    assert!(backend.is_attached());
    assert!(backend.is_no_ack_mode());
    assert_eq!(
        backend.target_description().architecture.as_deref(),
        Some("i386:x86-64")
    );
    assert_eq!(backend.get_state().threads.len(), 2);

    // Registers (including wide XMM0) and register write.
    let regs = backend.fetch_registers(1).expect("fetch registers");
    assert_eq!(regs.pc, 0x401000);
    assert_eq!(regs.get("rax"), Some(0x1122_3344_5566_7788));
    assert_eq!(regs.get_bytes("xmm0"), Some(vec![0xaa; 16]));
    backend
        .set_register(1, "rax", 0xdead_beef_cafe_babe)
        .expect("set rax");
    assert_eq!(
        backend.fetch_registers(1).unwrap().get("rax"),
        Some(0xdead_beef_cafe_babe)
    );

    // Binary memory write containing escaped bytes (#, $, }, *) + chunked read back.
    let payload = b"hello#$}*world\x00\xff";
    backend
        .write_memory(0x1010, payload)
        .expect("binary X write");
    assert_eq!(backend.read_memory(0x1010, payload.len()).unwrap(), payload);

    // Software breakpoint & write watchpoint lifecycle.
    backend.set_sw_breakpoint(0x401000).expect("Z0");
    backend
        .set_memory_breakpoint(0x5000, 8, MemoryBpKind::Write)
        .expect("Z2");
    assert_eq!(backend.list_breakpoints().len(), 2);

    // Continue: console output -> breakpoint -> watchpoint -> single step -> exit.
    backend.continue_execution().expect("vCont;c");
    assert!(matches!(
        backend.poll_event(1000).unwrap(),
        Some(DebugEvent::OutputString { ref message }) if message == "Hi!\n"
    ));
    assert!(matches!(
        backend.poll_event(1000).unwrap(),
        Some(DebugEvent::BreakpointHit {
            address: 0x401000,
            thread_id: 1
        })
    ));

    backend.continue_execution().expect("vCont;c #2");
    assert!(matches!(
        backend.poll_event(1000).unwrap(),
        Some(DebugEvent::WatchpointHit {
            address: 0x5000,
            size: 8,
            write: true,
            thread_id: 2,
            ..
        })
    ));

    backend.single_step().expect("vCont;s");
    assert!(matches!(
        backend.poll_event(1000).unwrap(),
        Some(DebugEvent::SingleStep { thread_id: 2 })
    ));

    backend.remove_sw_breakpoint(0x401000).expect("z0");
    backend.remove_memory_breakpoint(0x5000).expect("z2");
    assert!(backend.list_breakpoints().is_empty());

    backend.continue_execution().expect("vCont;c to exit");
    assert!(matches!(
        backend.poll_event(1000).unwrap(),
        Some(DebugEvent::ProcessExited { exit_code: 7 })
    ));
    assert!(!backend.is_attached());

    // Timeline captured the stop snapshots (breakpoint, watchpoint, single-step).
    assert_eq!(timeline.lock().unwrap().snapshot_count(), 3);

    backend.detach().expect("detach");
    let _ = stub.join();
}

#[test]
fn falls_back_to_hex_m_write_when_x_is_unsupported() {
    let mut cfg = FakeStubConfig::x64_default();
    cfg.supports_binary_write = false;
    let (url, stub) = spawn_fake_stub(cfg);
    let mut backend = GdbRemoteBackend::new();
    backend.connect_url(&url).unwrap();

    backend.write_memory(0x1020, b"fallback#$").unwrap();
    assert_eq!(backend.read_memory(0x1020, 10).unwrap(), b"fallback#$");

    backend.detach().unwrap();
    let _ = stub.join();
}

#[test]
fn supports_aarch64_target_xml_and_capabilities() {
    let mut cfg = FakeStubConfig::x64_default();
    cfg.root_xml = AARCH64_XML;
    cfg.fragments.clear();
    cfg.regs_bytes = [
        0x42u64.to_le_bytes(),
        0x8000_0000u64.to_le_bytes(),
        0xffff_0000_1234u64.to_le_bytes(),
    ]
    .concat();
    let (url, stub) = spawn_fake_stub(cfg);
    let mut backend = GdbRemoteBackend::new();
    backend.connect_url(&url).unwrap();

    let regs = backend.fetch_registers(1).unwrap();
    assert_eq!(regs.get("x0"), Some(0x42));
    assert_eq!(regs.get("sp"), Some(0x8000_0000));
    assert_eq!(regs.pc, 0xffff_0000_1234);

    let caps = backend.capabilities();
    assert_eq!(caps.backend, DebugBackendKind::GdbRemote);
    assert_eq!(caps.availability, BackendAvailability::Available);
    assert_eq!(
        caps.operation(DebugOperation::Launch).unwrap().support,
        OperationSupport::Unsupported {
            reason: CapabilityReason::OperationNotImplemented,
        }
    );
    assert_eq!(
        caps.operation(DebugOperation::MemoryRead).unwrap().support,
        OperationSupport::Supported
    );

    backend.detach().unwrap();
    let _ = stub.join();
}

#[test]
fn negative_controls_fail_closed() {
    // 1. Unsupported URL scheme (KDNET stays outside core).
    assert!(GdbRemoteTarget::parse_url("kdnet://127.0.0.1:50000").is_err());

    // 2. Stub error reply E01 on memory read fails closed.
    let mut cfg_err = FakeStubConfig::x64_default();
    cfg_err.fail_memory_read = true;
    let (url_err, stub_err) = spawn_fake_stub(cfg_err);
    let mut b_err = GdbRemoteBackend::new();
    b_err.connect_url(&url_err).unwrap();
    let err = b_err.read_memory(0x1000, 16).unwrap_err();
    assert!(err.to_string().contains("E01"), "{err}");
    b_err.detach().unwrap();
    let _ = stub_err.join();

    // 3. Corrupted checksum in no-ACK mode is rejected.
    let mut cfg_bad = FakeStubConfig::x64_default();
    cfg_bad.corrupt_memory_checksum = true;
    let (url_bad, stub_bad) = spawn_fake_stub(cfg_bad);
    let mut b_bad = GdbRemoteBackend::new();
    b_bad.connect_url(&url_bad).unwrap();
    let err = b_bad.read_memory(0x1000, 8).unwrap_err();
    assert!(err.to_string().contains("checksum mismatch"), "{err}");
    b_bad.detach().unwrap();
    let _ = stub_bad.join();
}

/// Spawn a real `qemu-system-*` process with `-gdb tcp:127.0.0.1:<port> -S`
/// and exercise `GdbRemoteBackend` end-to-end against it.
#[cfg(unix)]
fn run_live_qemu_test(bin: &str, machine_args: &[&str], expect_arch_substr: &str, mem_addr: u64) {
    use std::net::TcpStream;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    // Reserve an ephemeral port, then hand it to QEMU.
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = probe.local_addr().expect("local addr").port();
    drop(probe);

    let child = Command::new(bin)
        .args(machine_args)
        .args([
            "-gdb",
            &format!("tcp:127.0.0.1:{port}"),
            "-S",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "none",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {bin}: {e}"));

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _guard = ChildGuard(child);

    let deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("{bin}: failed to connect to gdbstub on port {port}: {e}"),
        }
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

    let url = format!("gdb-remote://127.0.0.1:{port}");
    let mut backend = GdbRemoteBackend::new();
    backend
        .connect_stream(Box::new(stream), url)
        .unwrap_or_else(|e| panic!("{bin}: connect failed: {e}"));

    assert!(backend.is_attached(), "{bin}: should be attached");
    let arch = backend
        .target_description()
        .architecture
        .clone()
        .unwrap_or_default();
    assert!(
        arch.to_ascii_lowercase().contains(expect_arch_substr),
        "{bin}: unexpected target.xml arch `{arch}` (expected `{expect_arch_substr}`)"
    );
    let threads = backend.query_threads().expect("query vCPUs");
    assert_eq!(threads.len(), 2, "{bin}: expected 2 vCPUs from -smp 2");

    let regs_before = backend.fetch_registers(1).expect("fetch registers");
    assert!(
        !regs_before.is_empty(),
        "{bin}: register state should not be empty"
    );

    let mem = backend.read_memory(mem_addr, 16).expect("read memory");
    assert_eq!(mem.len(), 16, "{bin}: expected 16 bytes");

    backend.single_step().expect("single step");
    let stop = backend
        .poll_event(2000)
        .expect("poll step event")
        .expect("expected stop reply after single_step");
    assert!(
        matches!(
            stop,
            DebugEvent::SingleStep { .. } | DebugEvent::BreakpointHit { .. }
        ),
        "{bin}: unexpected stop event: {stop:?}"
    );
    let regs_after = backend
        .fetch_registers(1)
        .expect("fetch registers after step");
    eprintln!(
        "[LIVE {bin}] arch={arch} vcpus={} pc=0x{:x}->0x{:x} regs={} mem[0..4]={:02x?}",
        threads.len(),
        regs_before.pc,
        regs_after.pc,
        regs_before.len(),
        &mem[..4]
    );

    backend.detach().expect("detach");
}

#[cfg(unix)]
#[test]
#[ignore = "requires qemu-system-x86_64 installed on host"]
fn live_qemu_system_x86_64() {
    run_live_qemu_test(
        "qemu-system-x86_64",
        &["-machine", "pc", "-smp", "2", "-m", "64M"],
        "i386",
        0xffff_fff0,
    );
}

#[cfg(unix)]
#[test]
#[ignore = "requires qemu-system-aarch64 installed on host"]
fn live_qemu_system_aarch64() {
    run_live_qemu_test(
        "qemu-system-aarch64",
        &[
            "-machine",
            "virt",
            "-cpu",
            "cortex-a57",
            "-smp",
            "2",
            "-m",
            "64M",
        ],
        "aarch64",
        0x4000_0000,
    );
}

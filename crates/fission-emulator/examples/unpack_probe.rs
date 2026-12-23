//! Diagnostic driver for emulated unpacking of a packed PE/ELF image.
//!
//! Usage: `unpack_probe <binary> [max_instructions] [dump_first_exec_section_path]`

use std::time::Duration;

use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::{LinuxEnv, OsEnvironment, WindowsEnv};
use fission_emulator::pcode::state::MachineState;
use fission_emulator::{UnpackLimits, emulate_unpack};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

struct PrintSubscriber;

impl tracing::Subscriber for PrintSubscriber {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target().contains("fission_emulator::os::windows")
    }
    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Msg(String);
        impl tracing::field::Visit for Msg {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut msg = Msg(String::new());
        event.record(&mut msg);
        if !msg.0.is_empty() {
            // Messages quote guest strings: keep terminal escapes out.
            let text: String = msg
                .0
                .chars()
                .map(|c| if c.is_control() { '.' } else { c })
                .collect();
            println!("  [trace] {text}");
        }
    }
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

fn dump_first_exec_section(emu: &Emulator, path: &str) {
    if let Some(sec0) = emu.binary.sections.iter().find(|s| s.is_executable) {
        // The size is the header's claim.
        let len = sec0.virtual_size.max(sec0.file_size).min(64 << 20) as usize;
        if let Ok(sec) =
            emu.state
                .read_space_readonly(emu.state.ram_space(), sec0.virtual_address, len)
        {
            std::fs::write(path, sec).expect("write section dump");
            println!(
                "  dumped {:#x}..{:#x} -> {path}",
                sec0.virtual_address,
                sec0.virtual_address + len as u64
            );
        }
    }
}

fn main() {
    let _ = tracing::subscriber::set_global_default(PrintSubscriber);
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: unpack_probe <binary> [max_instructions] [dump_path]");
        std::process::exit(2);
    }
    let path = &args[0];
    let max_inst: u64 = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(200_000_000);
    let dump_path = args.get(2);

    let binary = LoadedBinary::from_file(path).expect("load binary");
    println!(
        "=== {path} ({} {}-bit entry={:#x} base={:#x})",
        binary.format,
        if binary.is_64bit { 64 } else { 32 },
        binary.entry_point,
        binary.image_base
    );

    // The stub needs the loader and the system calls of its own format.
    let mut state = MachineState::new();
    let (pe_info, elf_info, os): (_, _, Box<dyn OsEnvironment>) =
        if binary.format.starts_with("ELF") {
            let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary)
                .expect("load_elf");
            (None, Some(info), Box::new(LinuxEnv::new()))
        } else {
            let info = fission_emulator::os::windows::loader::load_pe(&mut state, &binary)
                .expect("load_pe");
            (Some(info), None, Box::new(WindowsEnv::new()))
        };
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, os).expect("emulator");
    if let Some(info) = pe_info {
        emu.apply_windows_image(info).expect("apply_windows_image");
    }
    if let Some(info) = elf_info {
        emu.apply_linux_image(info).expect("apply_linux_image");
    }
    emu.set_host_stdout_echo(false);

    let limits = UnpackLimits {
        max_instructions: max_inst,
        max_wall_clock: Duration::from_secs(120),
        ..UnpackLimits::default()
    };
    match emulate_unpack(&mut emu, &limits) {
        Ok(res) => {
            println!(
                "  OK oep={:#x} from={:#x} dirty_pages={} layers={} insns={} imports={} regions={}",
                res.oep,
                res.oep_evidence.transfer_from,
                res.oep_evidence.dirty_pages,
                res.oep_evidence.layers,
                res.instructions_executed,
                res.imports.len(),
                res.regions.len(),
            );
            if let Some(p) = dump_path {
                dump_first_exec_section(&emu, p);
            }
        }
        Err(err) => {
            println!("  ERR pc={:#x} insns={}: {err}", emu.pc, emu.inst_count);
            if let Some(p) = dump_path {
                dump_first_exec_section(&emu, p);
            }
            println!("  metrics={:?}", emu.metrics.userops);
        }
    }
}

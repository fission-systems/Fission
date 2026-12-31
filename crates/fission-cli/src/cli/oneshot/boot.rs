//! `fission_cli boot`: thin wrapper around `fission_emulator::system::boot_system_file`.
//!
//! No emulation semantics live in the CLI; this module only converts flags into
//! [`SystemBootConfig`] and prints the returned [`SystemBootReport`].

use anyhow::{Context, Result};
use fission_emulator::system::{
    StoppedBoot, SystemBootConfig, SystemBootKind, SystemBootReport, boot_system_file,
};
use serde::Serialize;

use crate::cli::args::{BootArgs, BootFormatArg};

#[derive(Serialize)]
struct BootReportJson {
    kind: &'static str,
    entry_pc: String,
    instructions: u64,
    interrupts_delivered: u64,
    uefi_calls: u64,
    jit_blocks_run: u64,
    powered_off: bool,
    reset_requested: bool,
    triple_faulted: bool,
    serial_output: String,
    console_output: String,
    boot_path: Option<String>,
    jit_compiled: bool,
    /// The error that ended the run.
    stopped_by: Option<String>,
}

fn kind_label(kind: SystemBootKind) -> &'static str {
    match kind {
        SystemBootKind::Auto => "auto",
        SystemBootKind::UefiDisk => "uefi-disk",
        SystemBootKind::UefiPe => "uefi-pe",
        SystemBootKind::LinuxBzImage => "bzimage",
        SystemBootKind::Multiboot1 => "multiboot1",
    }
}

pub(crate) fn run(args: &BootArgs) -> Result<()> {
    // `boot` runs the image, so a model file is refused as it is elsewhere.
    crate::cli::unpack::refuse_model_file(&args.image)?;
    let initrd = match &args.initrd {
        Some(path) => Some(
            std::fs::read(path)
                .map_err(crate::cli::contract::mark_input_read_error)
                .with_context(|| format!("failed to read initrd {}", path.display()))?,
        ),
        None => None,
    };
    let kind = match args.format {
        BootFormatArg::Auto => SystemBootKind::Auto,
        BootFormatArg::UefiDisk => SystemBootKind::UefiDisk,
        BootFormatArg::UefiPe => SystemBootKind::UefiPe,
        BootFormatArg::Bzimage => SystemBootKind::LinuxBzImage,
        BootFormatArg::Multiboot1 => SystemBootKind::Multiboot1,
    };
    let cfg = SystemBootConfig {
        kind,
        ram_bytes: args.ram_mib.saturating_mul(1024 * 1024),
        cpus: args.cpus,
        max_steps: args.max_steps,
        cycles_per_instruction: args.cycles_per_instruction.max(1),
        cmdline: args.cmdline.clone(),
        initrd,
        use_jit: args.jit,
        jit_slab_bytes: args.jit_slab_kib.saturating_mul(1024).max(64 * 1024),
        jit_hot_threshold: args.jit_hot_threshold.max(1),
    };
    if args.jit {
        eprintln!(
            "warning: --jit has no effect: compiled code does not run a booted guest, whose memory is on the machine's bus"
        );
    }
    let booted = boot_system_file(&args.image, &cfg);
    match &booted {
        Ok(report) => print_report(report, None, args.json)?,
        // What the guest wrote before the error helps to understand it.
        Err(error) => {
            if let Some(StoppedBoot(report)) = error.downcast_ref() {
                print_report(report, Some(error), args.json)?;
            }
        }
    }
    booted
        .map(drop)
        .with_context(|| format!("failed to boot {}", args.image.display()))
}

fn print_report(
    report: &SystemBootReport,
    stopped_by: Option<&anyhow::Error>,
    json: bool,
) -> Result<()> {
    let serial = String::from_utf8_lossy(&report.stats.serial_output).into_owned();
    let jit_compiled = cfg!(feature = "jit");

    if json {
        let out = BootReportJson {
            kind: kind_label(report.kind),
            entry_pc: format!("0x{:x}", report.entry_pc),
            instructions: report.stats.instructions,
            interrupts_delivered: report.stats.interrupts_delivered,
            uefi_calls: report.stats.uefi_calls,
            jit_blocks_run: report.stats.jit_blocks_run,
            powered_off: report.stats.powered_off,
            reset_requested: report.stats.reset_requested,
            triple_faulted: report.stats.triple_faulted,
            serial_output: serial,
            console_output: report.console_output.clone(),
            boot_path: report.boot_path.clone(),
            jit_compiled,
            // Without the first link, which says how far the run got.
            stopped_by: stopped_by.map(|error| {
                let causes: Vec<String> = error.chain().skip(1).map(ToString::to_string).collect();
                causes.join(": ")
            }),
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "kind={} entry=0x{:x} instructions={} interrupts={} uefi_calls={} jit_blocks={} powered_off={} reset={} triple_fault={}",
            kind_label(report.kind),
            report.entry_pc,
            report.stats.instructions,
            report.stats.interrupts_delivered,
            report.stats.uefi_calls,
            report.stats.jit_blocks_run,
            report.stats.powered_off,
            report.stats.reset_requested,
            report.stats.triple_faulted,
        );
        if let Some(path) = &report.boot_path {
            println!("boot_path={path}");
        }
        if !report.console_output.is_empty() {
            print!("{}", report.console_output);
        }
        if !serial.is_empty() {
            print!("{serial}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::{ParsedInvocation, parse_oneshot_args_from};

    #[test]
    fn boot_cli_parses_flags_and_boots_multiboot1_json() {
        // Minimal Multiboot1 kernel printing "CLI\n" on COM1 and triggering ACPI S5 poweroff.
        #[rustfmt::skip]
        let code: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03, // mov dx, 0x3F8
            0xB0, b'C', 0xEE,
            0xB0, b'L', 0xEE,
            0xB0, b'I', 0xEE,
            0xB0, b'\n', 0xEE,
            0x66, 0xBA, 0x04, 0x06, // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20, // mov ax, 0x2000
            0x66, 0xEF,             // out dx, ax
            0xFA, 0xF4,             // cli; hlt
        ];
        const LOAD_ADDR: u32 = 0x10_0000;
        let flags = 1u32 << 16; // a.out kludge
        let magic = 0x1BAD_B002u32;
        let checksum = 0u32.wrapping_sub(magic.wrapping_add(flags));
        let mut img = vec![0u8; 64 + code.len()];
        let img_len = img.len() as u32;
        img[0..4].copy_from_slice(&magic.to_le_bytes());
        img[4..8].copy_from_slice(&flags.to_le_bytes());
        img[8..12].copy_from_slice(&checksum.to_le_bytes());
        img[12..16].copy_from_slice(&LOAD_ADDR.to_le_bytes()); // header_addr
        img[16..20].copy_from_slice(&LOAD_ADDR.to_le_bytes()); // load_addr
        img[20..24].copy_from_slice(&(LOAD_ADDR + img_len).to_le_bytes());
        img[24..28].copy_from_slice(&(LOAD_ADDR + img_len).to_le_bytes());
        img[28..32].copy_from_slice(&(LOAD_ADDR + 64).to_le_bytes()); // entry_addr
        img[64..].copy_from_slice(code);

        let dir = std::env::temp_dir().join(format!("fission_cli_boot_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let img_path = dir.join("kernel.mb");
        std::fs::write(&img_path, &img).unwrap();

        let parsed = parse_oneshot_args_from([
            "fission_cli",
            "boot",
            img_path.to_str().unwrap(),
            "--format",
            "multiboot1",
            "--ram-mib",
            "16",
            "--max-steps",
            "200",
            "--json",
        ]);
        let ParsedInvocation::Boot(args) = parsed else {
            panic!("expected ParsedInvocation::Boot");
        };
        assert_eq!(args.format, BootFormatArg::Multiboot1);
        assert_eq!(args.ram_mib, 16);
        assert_eq!(args.cpus, 1, "the default has to be one that boots");
        assert!(args.json);

        let report = boot_system_file(
            &args.image,
            &SystemBootConfig {
                kind: SystemBootKind::Multiboot1,
                ram_bytes: 16 * 1024 * 1024,
                cpus: 1,
                max_steps: 200,
                ..SystemBootConfig::default()
            },
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(report.stats.powered_off);
        assert_eq!(report.stats.serial_output, b"CLI\n");
    }
}

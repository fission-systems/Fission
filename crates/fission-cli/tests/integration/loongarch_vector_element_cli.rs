//! LoongArch vector element insert and pick decompile to the lane they name:
//! an insert keeps the other lanes of its register, and a pick or a
//! register-to-register insert takes only the lane's bytes from its source.

use std::process::Command;

const RET: u32 = 0x4c00_0020;
const VLD_VR0_A0: u32 = 0x2c00_0080;
const VLD_VR1_A0: u32 = 0x2c00_0081;
const VST_VR0_A0: u32 = 0x2c40_0080;
const XVLD_XR0_A0: u32 = 0x2c80_0080;
const XVLD_XR1_A0: u32 = 0x2c80_0081;
const XVLD_XR1_A1: u32 = 0x2c80_00a1;
const XVST_XR0_A0: u32 = 0x2cc0_0080;

/// The one line of `code` decompiled that starts with `prefix`.
fn decompiled_line(test: &str, code: &[u32], prefix: &str) -> String {
    let dir = std::env::temp_dir().join(format!("fission-lavec-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let blob = dir.join("blob.bin");
    let bytes: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    std::fs::write(&blob, bytes).expect("write blob");
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--language", "Loongarch:LE:64:lp64d", "--base", "0x20000"])
        .arg("decomp")
        .arg(&blob)
        .args(["--addr", "0x20000", "--no-db"])
        .current_dir(&dir)
        .output()
        .expect("run fission_cli");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with(prefix));
    let line = lines
        .next()
        .unwrap_or_else(|| panic!("no `{prefix}`:\n{text}"));
    assert_eq!(lines.next(), None, "{text}");
    line.to_string()
}

/// `vinsgr2vr.{w,d} $vr0, $a1, index` between a load and a store of `$vr0`.
#[test]
fn an_lsx_insert_keeps_the_other_lanes() {
    for (name, insert, expected) in [
        (
            "vins_w0",
            0x72eb_e0a0,
            "*(unsigned __int128 *)(a0) = *(undefined16 *)(a0) & ~4294967295 \
             | (unsigned __int128)(uint)a1_lo;",
        ),
        (
            "vins_w1",
            0x72eb_e4a0,
            "*(unsigned __int128 *)(a0) = *(undefined16 *)(a0) \
             & ~((unsigned __int128)4294967295 << 32) | (unsigned __int128)(uint)a1_lo << 32;",
        ),
        (
            "vins_d0",
            0x72eb_f0a0,
            "*(unsigned __int128 *)(a0) = *(undefined16 *)(a0) \
             & ~(unsigned __int128)0xffffffffffffffffULL | (unsigned __int128)a1;",
        ),
        (
            "vins_d1",
            0x72eb_f4a0,
            "*(unsigned __int128 *)(a0) = *(undefined16 *)(a0) \
             & ~((unsigned __int128)0xffffffffffffffffULL << 64) | (unsigned __int128)a1 << 64;",
        ),
    ] {
        let code = [VLD_VR0_A0, insert, VST_VR0_A0, RET];
        assert_eq!(decompiled_line(name, &code, "*("), expected, "{name}");
    }
}

/// `xvinsgr2vr.{w,d} $xr0, $a1, index` and `xvinsve0.{w,d} $xr0, $xr1, index`.
#[test]
fn a_lasx_insert_keeps_the_other_lanes_and_takes_one_lane() {
    let general = |insert| vec![XVLD_XR0_A0, insert, XVST_XR0_A0, RET];
    let element = |insert| vec![XVLD_XR0_A0, XVLD_XR1_A1, insert, XVST_XR0_A0, RET];
    for (name, code, expected) in [
        (
            "xins_w0",
            general(0x76eb_c0a0),
            "*(int256 *)(a0) = *(undefined32 *)(a0) & ~4294967295 | (int256)(uint)a1_lo;",
        ),
        (
            "xins_w1",
            general(0x76eb_c4a0),
            "*(int256 *)(a0) = *(undefined32 *)(a0) & ~(4294967295 << 32) \
             | (int256)(uint)a1_lo << 32;",
        ),
        (
            "xins_d0",
            general(0x76eb_e0a0),
            "*(int256 *)(a0) = *(undefined32 *)(a0) & ~(int256)0xffffffffffffffffULL \
             | (int256)a1;",
        ),
        (
            "xins_d1",
            general(0x76eb_e4a0),
            "*(int256 *)(a0) = *(undefined32 *)(a0) \
             & ~((int256)0xffffffffffffffffULL << 64) | (int256)a1 << 64;",
        ),
        (
            "xinsve_w0",
            element(0x76ff_c020),
            "*(int256 *)(a0) = *(undefined32 *)(a0) & ~4294967295 \
             | (int256)(uint)*(undefined32 *)(a1);",
        ),
        (
            "xinsve_w1",
            element(0x76ff_c420),
            "*(int256 *)(a0) = *(undefined32 *)(a0) & ~(4294967295 << 32) \
             | (int256)(uint)*(undefined32 *)(a1) << 32;",
        ),
        (
            "xinsve_d0",
            element(0x76ff_e020),
            "*(int256 *)(a0) = *(undefined32 *)(a0) & ~(int256)0xffffffffffffffffULL \
             | (int256)(unsigned long long)*(undefined32 *)(a1);",
        ),
        (
            "xinsve_d1",
            element(0x76ff_e420),
            "*(int256 *)(a0) = *(undefined32 *)(a0) \
             & ~((int256)0xffffffffffffffffULL << 64) \
             | (int256)(unsigned long long)*(undefined32 *)(a1) << 64;",
        ),
    ] {
        assert_eq!(decompiled_line(name, &code, "*("), expected, "{name}");
    }
}

/// `xvpickve.{w,d} $xr0, $xr1, index` and `[x]vpickve2gr.{w,d} $a0, _, index`.
#[test]
fn a_pick_takes_one_lane() {
    let lasx = |pick| vec![XVLD_XR1_A1, pick, XVST_XR0_A0, RET];
    for (name, code, expected) in [
        (
            "xpick_w0",
            lasx(0x7703_c020),
            "*(int256 *)(a0) = (int256)(uint)*(undefined32 *)(a1);",
        ),
        (
            "xpick_w1",
            lasx(0x7703_c420),
            "*(int256 *)(a0) = (int256)(uint)(*(undefined32 *)(a1) >> 32);",
        ),
        (
            "xpick_d0",
            lasx(0x7703_e020),
            "*(int256 *)(a0) = (int256)(unsigned long long)*(undefined32 *)(a1);",
        ),
        (
            "xpick_d1",
            lasx(0x7703_e420),
            "*(int256 *)(a0) = (int256)(unsigned long long)(*(undefined32 *)(a1) >> 64);",
        ),
    ] {
        assert_eq!(decompiled_line(name, &code, "*("), expected, "{name}");
    }
    for (name, load, pick, expected) in [
        (
            "vpickg_w0",
            VLD_VR1_A0,
            0x72ef_e024,
            "return (long long)(int)*(undefined16 *)(a0);",
        ),
        (
            "vpickg_w1",
            VLD_VR1_A0,
            0x72ef_e424,
            "return (long long)(int)((unsigned __int128)*(undefined16 *)(a0) / 4294967296);",
        ),
        (
            "vpickg_d0",
            VLD_VR1_A0,
            0x72ef_f024,
            "return (unsigned long long)*(undefined16 *)(a0);",
        ),
        (
            "vpickg_d1",
            VLD_VR1_A0,
            0x72ef_f424,
            "return (unsigned long long)(*(undefined16 *)(a0) >> 64);",
        ),
        (
            "xpickg_w0",
            XVLD_XR1_A0,
            0x76ef_c024,
            "return (long long)(int)*(undefined32 *)(a0);",
        ),
        (
            "xpickg_w1",
            XVLD_XR1_A0,
            0x76ef_c424,
            "return (long long)(int)(*(undefined32 *)(a0) >> 32);",
        ),
        (
            "xpickg_d0",
            XVLD_XR1_A0,
            0x76ef_e024,
            "return (unsigned long long)*(undefined32 *)(a0);",
        ),
        (
            "xpickg_d1",
            XVLD_XR1_A0,
            0x76ef_e424,
            "return (unsigned long long)(*(undefined32 *)(a0) >> 64);",
        ),
    ] {
        assert_eq!(
            decompiled_line(name, &[load, pick, RET], "return"),
            expected,
            "{name}"
        );
    }
}

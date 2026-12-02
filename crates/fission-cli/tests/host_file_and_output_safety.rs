use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const TEXT_VA: u64 = 0x401000;
const TEXT_OFFSET: usize = 0x100;
const RODATA_VA: u64 = 0x402000;
const RODATA_OFFSET: usize = 0x140;
const MALICIOUS_SECTION_NAME: &str = ".rodata\x1b[31m\u{202e}fake\x1b[0m";
const MALICIOUS_STRING: &str = "token\r\nsecret";
const MALICIOUS_NOTE: &str = "note\x1b[31mINJECT\x1b[0m\r\u{202e}tail";

fn push_u16(buf: &mut Vec<u8>, off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn push_u64(buf: &mut Vec<u8>, off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_shdr64(
    buf: &mut Vec<u8>,
    off: usize,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_addralign: u64,
) {
    push_u32(buf, off, sh_name);
    push_u32(buf, off + 4, sh_type);
    push_u64(buf, off + 8, sh_flags);
    push_u64(buf, off + 16, sh_addr);
    push_u64(buf, off + 24, sh_offset);
    push_u64(buf, off + 32, sh_size);
    push_u32(buf, off + 40, 0);
    push_u32(buf, off + 44, 0);
    push_u64(buf, off + 48, sh_addralign);
    push_u64(buf, off + 56, 0);
}

/// Build a synthetic minimal ELF64 x86-64 fixture with no real secrets/samples.
fn synthetic_elf64() -> Vec<u8> {
    let total_size = 0x300;
    let mut buf = vec![0u8; total_size];

    // ELF64 identification & header
    buf[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    push_u16(&mut buf, 16, 2); // ET_EXEC
    push_u16(&mut buf, 18, 0x3e); // EM_X86_64
    push_u32(&mut buf, 20, 1); // EV_CURRENT
    push_u64(&mut buf, 24, TEXT_VA); // e_entry
    push_u64(&mut buf, 32, 64); // e_phoff
    push_u64(&mut buf, 40, 0x200); // e_shoff
    push_u32(&mut buf, 48, 0); // e_flags
    push_u16(&mut buf, 52, 64); // e_ehsize
    push_u16(&mut buf, 54, 56); // e_phentsize
    push_u16(&mut buf, 56, 1); // e_phnum
    push_u16(&mut buf, 58, 64); // e_shentsize
    push_u16(&mut buf, 60, 4); // e_shnum
    push_u16(&mut buf, 62, 3); // e_shstrndx

    // Program header PT_LOAD covering .text
    push_u32(&mut buf, 64, 1); // p_type = PT_LOAD
    push_u32(&mut buf, 68, 5); // p_flags = PF_R | PF_X
    push_u64(&mut buf, 72, TEXT_OFFSET as u64);
    push_u64(&mut buf, 80, TEXT_VA);
    push_u64(&mut buf, 88, TEXT_VA);
    push_u64(&mut buf, 96, 0x40);
    push_u64(&mut buf, 104, 0x40);
    push_u64(&mut buf, 112, 0x1000);

    // .text payload (push rbp; mov rbp, rsp; ret)
    buf[TEXT_OFFSET..TEXT_OFFSET + 5].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0xc3]);

    // .rodata payload containing control bytes (\r, \n) extracted as an ASCII string
    let sbytes = MALICIOUS_STRING.as_bytes();
    buf[RODATA_OFFSET..RODATA_OFFSET + sbytes.len()].copy_from_slice(sbytes);
    buf[RODATA_OFFSET + sbytes.len()] = 0;

    // .shstrtab at 0x180
    let mut shstrtab = vec![0u8];
    let name_text = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let name_rodata = shstrtab.len() as u32;
    shstrtab.extend_from_slice(MALICIOUS_SECTION_NAME.as_bytes());
    shstrtab.push(0);
    let name_shstr = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    assert!(shstrtab.len() <= 0x80);
    buf[0x180..0x180 + shstrtab.len()].copy_from_slice(&shstrtab);

    // Section headers at 0x200
    // [0] SHT_NULL already zeroed
    // [1] .text
    write_shdr64(
        &mut buf,
        0x240,
        name_text,
        1,
        6, // SHF_ALLOC | SHF_EXECINSTR
        TEXT_VA,
        TEXT_OFFSET as u64,
        0x40,
        16,
    );
    // [2] .rodata with terminal control / bidi bytes in its name
    write_shdr64(
        &mut buf,
        0x280,
        name_rodata,
        1,
        2, // SHF_ALLOC
        RODATA_VA,
        RODATA_OFFSET as u64,
        0x40,
        8,
    );
    // [3] .shstrtab
    write_shdr64(
        &mut buf,
        0x2c0,
        name_shstr,
        3, // SHT_STRTAB
        0,
        0,
        0x180,
        shstrtab.len() as u64,
        1,
    );

    buf
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

fn count_patch_temp_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".fission-patch."))
        .count()
}

#[test]
fn patch_preserves_original_binary_refuses_aliases_and_sets_private_mode() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let input = dir.path().join("input.elf");
    let original_bytes = synthetic_elf64();
    std::fs::write(&input, &original_bytes).expect("write input");
    let addr = format!("0x{TEXT_VA:x}");

    let patched = dir.path().join("patched.elf");
    let out = cli(&[
        "patch",
        input.to_str().unwrap(),
        "--addr",
        &addr,
        "--bytes",
        "9090",
        "--output",
        patched.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "patch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Original binary remains bit-for-bit identical.
    assert_eq!(std::fs::read(&input).expect("read input"), original_bytes);

    // Patched copy has the expected bytes at TEXT_OFFSET.
    let patched_bytes = std::fs::read(&patched).expect("read patched");
    assert_eq!(&patched_bytes[TEXT_OFFSET..TEXT_OFFSET + 2], &[0x90, 0x90]);
    assert_eq!(count_patch_temp_files(dir.path()), 0);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&patched)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Even with --force, --output pointing to input itself must fail.
    let same_fail = cli(&[
        "patch",
        input.to_str().unwrap(),
        "--addr",
        &addr,
        "--bytes",
        "9090",
        "--output",
        input.to_str().unwrap(),
        "--force",
    ]);
    assert!(!same_fail.status.success());
    let same_stderr = String::from_utf8_lossy(&same_fail.stderr);
    assert!(
        same_stderr.contains("--output is the input binary"),
        "unexpected stderr: {same_stderr}"
    );
    assert_eq!(std::fs::read(&input).expect("read input"), original_bytes);

    #[cfg(unix)]
    {
        let hardlink = dir.path().join("input_hardlink.elf");
        std::fs::hard_link(&input, &hardlink).expect("hardlink");
        let hl_fail = cli(&[
            "patch",
            input.to_str().unwrap(),
            "--addr",
            &addr,
            "--bytes",
            "9090",
            "--output",
            hardlink.to_str().unwrap(),
            "--force",
        ]);
        assert!(!hl_fail.status.success());
        let hl_stderr = String::from_utf8_lossy(&hl_fail.stderr);
        assert!(
            hl_stderr.contains("--output is the input binary"),
            "unexpected stderr: {hl_stderr}"
        );

        let symlink = dir.path().join("input_symlink.elf");
        std::os::unix::fs::symlink(&input, &symlink).expect("symlink");
        let sl_fail = cli(&[
            "patch",
            input.to_str().unwrap(),
            "--addr",
            &addr,
            "--bytes",
            "9090",
            "--output",
            symlink.to_str().unwrap(),
            "--force",
        ]);
        assert!(!sl_fail.status.success());
        let sl_stderr = String::from_utf8_lossy(&sl_fail.stderr);
        assert!(
            sl_stderr.contains("--output is the input binary"),
            "unexpected stderr: {sl_stderr}"
        );
        assert_eq!(std::fs::read(&input).expect("read input"), original_bytes);
    }
}

#[test]
fn patch_no_clobber_refuses_existing_and_dangling_symlink_and_handles_concurrency() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let input = dir.path().join("input.elf");
    let original_bytes = synthetic_elf64();
    std::fs::write(&input, &original_bytes).expect("write input");
    let addr = format!("0x{TEXT_VA:x}");

    let existing = dir.path().join("existing.elf");
    std::fs::write(&existing, b"keep-existing").expect("write existing");
    let clobber_fail = cli(&[
        "patch",
        input.to_str().unwrap(),
        "--addr",
        &addr,
        "--bytes",
        "c3",
        "--output",
        existing.to_str().unwrap(),
    ]);
    assert!(!clobber_fail.status.success());
    let clobber_stderr = String::from_utf8_lossy(&clobber_fail.stderr);
    assert!(
        clobber_stderr.contains("exists; pass --force"),
        "unexpected stderr: {clobber_stderr}"
    );
    assert_eq!(
        std::fs::read(&existing).expect("read existing"),
        b"keep-existing"
    );

    #[cfg(unix)]
    {
        let dangling = dir.path().join("dangling.elf");
        let never_created = dir.path().join("victim.elf");
        std::os::unix::fs::symlink(&never_created, &dangling).expect("dangling symlink");

        let dangling_fail = cli(&[
            "patch",
            input.to_str().unwrap(),
            "--addr",
            &addr,
            "--bytes",
            "c3",
            "--output",
            dangling.to_str().unwrap(),
        ]);
        assert!(!dangling_fail.status.success());
        let dangling_stderr = String::from_utf8_lossy(&dangling_fail.stderr);
        assert!(
            dangling_stderr.contains("exists; pass --force"),
            "unexpected stderr: {dangling_stderr}"
        );
        assert!(!never_created.exists());

        // With --force, a symlink at the output is atomically replaced rather than followed.
        let target_file = dir.path().join("symlink_target.elf");
        std::fs::write(&target_file, b"untouched-target").expect("write target");
        let replace_link = dir.path().join("replace_link.elf");
        std::os::unix::fs::symlink(&target_file, &replace_link).expect("symlink");
        let force_ok = cli(&[
            "patch",
            input.to_str().unwrap(),
            "--addr",
            &addr,
            "--bytes",
            "90",
            "--output",
            replace_link.to_str().unwrap(),
            "--force",
        ]);
        assert!(
            force_ok.status.success(),
            "patch --force failed: {}",
            String::from_utf8_lossy(&force_ok.stderr)
        );
        assert_eq!(
            std::fs::read(&target_file).expect("read target"),
            b"untouched-target"
        );
        assert!(
            !std::fs::symlink_metadata(&replace_link)
                .expect("symlink metadata")
                .file_type()
                .is_symlink()
        );
    }

    // Concurrent no-clobber race to the same fresh output: at least one succeeds with clean bytes,
    // no corruption occurs, and zero temporary files leak.
    let race_out = dir.path().join("race.elf");
    let mut child1 = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args([
            "patch",
            input.to_str().unwrap(),
            "--addr",
            &addr,
            "--bytes",
            "9090",
            "--output",
            race_out.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child 1");
    let mut child2 = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args([
            "patch",
            input.to_str().unwrap(),
            "--addr",
            &addr,
            "--bytes",
            "cccc",
            "--output",
            race_out.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child 2");
    let s1 = child1.wait().expect("wait 1");
    let s2 = child2.wait().expect("wait 2");
    assert!(s1.success() ^ s2.success(), "s1={s1:?} s2={s2:?}");
    let winner = std::fs::read(&race_out).expect("read winner");
    let patch_pair = &winner[TEXT_OFFSET..TEXT_OFFSET + 2];
    assert!(
        patch_pair == [0x90, 0x90] || patch_pair == [0xcc, 0xcc],
        "unexpected bytes {patch_pair:02x?}"
    );
    assert_eq!(std::fs::read(&input).expect("read input"), original_bytes);
    assert_eq!(count_patch_temp_files(dir.path()), 0);
}

#[test]
fn strings_escapes_terminal_controls_in_human_mode_and_preserves_raw_json() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let input = dir.path().join("strings.elf");
    std::fs::write(&input, synthetic_elf64()).expect("write input");

    let human = cli(&["strings", input.to_str().unwrap(), "--min-len", "6"]);
    assert!(
        human.status.success(),
        "strings human failed: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let human_stdout = String::from_utf8(human.stdout).expect("utf8 stdout");
    assert!(
        !human_stdout.contains('\x1b')
            && !human_stdout.contains('\r')
            && !human_stdout.contains('\u{202e}'),
        "raw terminal control or bidi char leaked in human output: {human_stdout:?}"
    );
    assert!(human_stdout.contains("\\x1b[31m\\u{202e}fake\\x1b[0m"));
    assert!(human_stdout.contains("token\\r\\nsecret"));

    let json = cli(&[
        "strings",
        input.to_str().unwrap(),
        "--min-len",
        "6",
        "--json",
    ]);
    assert!(json.status.success());
    let rows: Value = serde_json::from_slice(&json.stdout).expect("parse strings JSON");
    let arr = rows.as_array().expect("JSON array");
    let entry = arr
        .iter()
        .find(|row| row["string"] == MALICIOUS_STRING)
        .expect("malicious string entry in JSON");
    assert_eq!(entry["section"], MALICIOUS_SECTION_NAME);
}

#[test]
fn db_escapes_terminal_controls_in_human_mode_and_preserves_raw_json() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let input = dir.path().join("db_target.elf");
    let project = dir.path().join("db_target.fission");
    std::fs::write(&input, synthetic_elf64()).expect("write input");

    let set_note = cli(&[
        "--db",
        project.to_str().unwrap(),
        "db",
        input.to_str().unwrap(),
        "note",
        &format!("0x{TEXT_VA:x}"),
        MALICIOUS_NOTE,
    ]);
    assert!(
        set_note.status.success(),
        "db note failed: {}",
        String::from_utf8_lossy(&set_note.stderr)
    );
    let note_stdout = String::from_utf8(set_note.stdout).expect("utf8 stdout");
    assert!(
        !note_stdout.contains('\x1b')
            && !note_stdout.contains('\r')
            && !note_stdout.contains('\u{202e}'),
        "raw terminal control leaked in db note human output: {note_stdout:?}"
    );

    let show_human = cli(&[
        "--db",
        project.to_str().unwrap(),
        "db",
        input.to_str().unwrap(),
        "show",
    ]);
    assert!(show_human.status.success());
    let show_stdout = String::from_utf8(show_human.stdout).expect("utf8 stdout");
    assert!(
        !show_stdout.contains('\x1b')
            && !show_stdout.contains('\r')
            && !show_stdout.contains('\u{202e}'),
        "raw terminal control leaked in db show human output: {show_stdout:?}"
    );
    assert!(show_stdout.contains("note\\x1b[31mINJECT\\x1b[0m\\r\\u{202e}tail"));

    let show_json = cli(&[
        "--db",
        project.to_str().unwrap(),
        "db",
        input.to_str().unwrap(),
        "show",
        "--json",
    ]);
    assert!(show_json.status.success());
    let parsed: Value = serde_json::from_slice(&show_json.stdout).expect("parse db show JSON");
    let key = format!("0x{TEXT_VA:x}");
    assert_eq!(parsed["comments"][&key]["text"], MALICIOUS_NOTE);
}

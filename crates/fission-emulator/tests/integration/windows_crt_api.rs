//! What a real Windows program asks the C runtime for.
//!
//! Six programs built from published sources -- sqlite3, lua, minigzip,
//! bzip2, zstd, cJSON -- were run under this emulator, and the report of what
//! they were waiting on was the specification for these handlers. This file
//! is that list turned into assertions, so the next person to touch the
//! layer finds out at `cargo test` rather than from a program that silently
//! prints nothing.
//!
//! The fixture is a PE from this crate's own fixtures, so these run
//! everywhere rather than only where the dev corpus is checked out.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::{BareMetalEnv, WindowsEnv};
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// Somewhere to put strings and output buffers the guest can reach.
const SCRATCH: u64 = 0x3000_0000;

fn windows_emulator() -> Emulator {
    emulator_for("win_x64_exit.exe")
}

/// The same on 32-bit x86, whose arguments and `va_list` slots are four bytes.
fn windows_x86_emulator() -> Emulator {
    emulator_for("win_x86_legacy_apis.exe")
}

fn emulator_for(fixture: &str) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture);
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::windows::loader::load_pe(&mut state, &binary).expect("pe");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    // `Emulator::new` runs `patch_imports`, which is what builds the CRT data
    // page these handlers hand out addresses inside.
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(WindowsEnv::new())).expect("emulator");
    emu.apply_windows_image(info).expect("image");
    emu.state
        .page_map
        .map_region(SCRATCH, 0x4000, prot::RW, true);
    emu
}

/// Call one API the way the dispatcher does, with the arguments where the
/// calling convention puts them. Returns the value in the return register.
fn call(emu: &mut Emulator, name: &str, args: &[u64]) -> u64 {
    // A real call has pushed a frame, so the stack argument area is inside
    // the mapped stack. Nothing has been pushed here, and the initial stack
    // pointer sits at the top of the region -- writing above it leaves the
    // mapping entirely.
    if args.len() > emu.arch.cc.arg_regs().len() {
        let sp = emu.read_register_u64(emu.arch.sp_reg).expect("sp");
        emu.write_register_u64(emu.arch.sp_reg, sp - 0x200)
            .expect("frame");
    }
    let registers = emu.arch.cc.arg_regs().len();
    for (index, value) in args.iter().enumerate() {
        if index < registers {
            let register = emu.arch.cc.arg_regs()[index];
            emu.write_register_u64(register, *value).expect("arg");
        } else {
            let offset = emu.arch.cc.stack_arg_offset(index - registers);
            let sp = emu
                .read_register_u64(emu.arch.sp_reg)
                .expect("stack pointer");
            let space = emu.state.ram_space();
            emu.state
                .write_space(space, sp + offset, &value.to_le_bytes())
                .expect("stack arg");
        }
    }

    // The environment and the emulator cannot both be borrowed, so it is
    // lifted out for the call and put back.
    let os = std::mem::replace(&mut emu.os, std::sync::Arc::new(BareMetalEnv::new()));
    os.dispatch_hle(emu, name).expect("dispatch");
    emu.os = os;

    emu.read_register_u64(emu.arch.cc.return_reg())
        .expect("return value")
}

/// Put a NUL-terminated string in guest memory and answer with its address.
fn plant(emu: &mut Emulator, at: u64, text: &str) -> u64 {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    let space = emu.state.ram_space();
    emu.state.write_space(space, at, &bytes).expect("plant");
    at
}

fn read_back(emu: &mut Emulator, at: u64, len: usize) -> Vec<u8> {
    let space = emu.state.ram_space();
    emu.state.read_space(space, at, len).expect("read back")
}

/// What the guest has written to a standard stream so far.
fn stream_text(emu: &Emulator, fd: u64) -> String {
    emu.vfs
        .files
        .get(&fd)
        .map(|file| String::from_utf8_lossy(&file.content).into_owned())
        .unwrap_or_default()
}

// ── The streams ─────────────────────────────────────────────────────────────

#[test]
fn the_three_standard_streams_are_distinct_and_name_their_descriptors() {
    let mut emu = windows_emulator();
    let streams: Vec<u64> = (0..3)
        .map(|i| call(&mut emu, "__acrt_iob_func", &[i]))
        .collect();

    assert!(
        streams.iter().all(|s| *s != 0),
        "__acrt_iob_func answered with a null FILE*: {streams:?}"
    );
    assert_ne!(streams[0], streams[1], "stdin and stdout are the same FILE");
    assert_ne!(
        streams[1], streams[2],
        "stdout and stderr are the same FILE"
    );

    // `_fileno` has to invert it, or a program that mixes the two APIs
    // writes its output to the wrong place.
    for (fd, stream) in streams.iter().enumerate() {
        assert_eq!(
            call(&mut emu, "_fileno", &[*stream]),
            fd as u64,
            "_fileno disagreed with __acrt_iob_func for stream {fd}"
        );
    }
}

#[test]
fn the_descriptor_apis_agree_with_gethandle() {
    let mut emu = windows_emulator();
    for fd in 0..3u64 {
        // STD_INPUT_HANDLE is -10, and stdout and stderr follow it down.
        let from_get_std = call(&mut emu, "GetStdHandle", &[(-10i64 - fd as i64) as u64]);
        let from_osfhandle = call(&mut emu, "_get_osfhandle", &[fd]);
        assert_eq!(
            from_osfhandle, from_get_std,
            "fd {fd}: _get_osfhandle and GetStdHandle named different handles"
        );
        assert_eq!(
            call(&mut emu, "GetFileType", &[from_osfhandle]),
            2, // FILE_TYPE_CHAR
            "fd {fd} is not a console, so the CRT will buffer its output"
        );
        assert_eq!(call(&mut emu, "_isatty", &[fd]), 1, "fd {fd} is not a tty");
    }
    assert_eq!(
        call(&mut emu, "_isatty", &[7]),
        0,
        "an ordinary descriptor claimed to be a console"
    );
}

// ── Formatted output, which is the whole point ──────────────────────────────

/// Lay out a `va_list` and call `__stdio_common_vfprintf` the way the
/// `printf` inline in the UCRT headers does.
fn vfprintf(emu: &mut Emulator, stream: u64, fmt: &str, args: &[u64]) -> u64 {
    let format = plant(emu, SCRATCH, fmt);
    let arglist = SCRATCH + 0x800;
    let space = emu.state.ram_space();
    for (index, value) in args.iter().enumerate() {
        emu.state
            .write_space(space, arglist + index as u64 * 8, &value.to_le_bytes())
            .expect("va_list");
    }
    call(
        emu,
        "__stdio_common_vfprintf",
        &[0, stream, format, 0, arglist],
    )
}

#[test]
fn printf_reaches_standard_output() {
    let mut emu = windows_emulator();
    let stdout = call(&mut emu, "__acrt_iob_func", &[1]);
    let before = stream_text(&emu, 1).len();

    let written = vfprintf(&mut emu, stdout, "answer=%d\n", &[42]);

    assert_eq!(written, "answer=42\n".len() as u64);
    assert!(
        stream_text(&emu, 1)[before..].contains("answer=42"),
        "stdout holds {:?}",
        stream_text(&emu, 1)
    );
}

/// stderr is a different stream, and keeping it different is information: a
/// program's diagnostics and its results are not the same thing.
#[test]
fn printf_to_stderr_does_not_land_on_stdout() {
    let mut emu = windows_emulator();
    let stderr = call(&mut emu, "__acrt_iob_func", &[2]);
    let stdout_before = stream_text(&emu, 1);

    let name = plant(&mut emu, SCRATCH + 0x400, "x.txt");
    vfprintf(&mut emu, stderr, "cannot open %s\n", &[name]);

    assert!(stream_text(&emu, 2).contains("cannot open x.txt"));
    assert_eq!(
        stream_text(&emu, 1),
        stdout_before,
        "a diagnostic landed on standard output"
    );
}

#[test]
fn sprintf_truncates_but_reports_the_full_length() {
    let mut emu = windows_emulator();
    let format = plant(&mut emu, SCRATCH, "%s-%d");
    let text = plant(&mut emu, SCRATCH + 0x400, "abcdefgh");
    let arglist = SCRATCH + 0x800;
    let buffer = SCRATCH + 0xC00;
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, arglist, &text.to_le_bytes())
        .expect("va_list");
    emu.state
        .write_space(space, arglist + 8, &7u64.to_le_bytes())
        .expect("va_list");

    let returned = call(
        &mut emu,
        "__stdio_common_vsprintf",
        &[0, buffer, 5, format, 0, arglist],
    );

    // "abcdefgh-7" is ten characters; four fit, plus the NUL.
    assert_eq!(returned, 10, "the return has to be the untruncated length");
    let written = read_back(&mut emu, buffer, 5);
    assert_eq!(&written, b"abcd\0", "got {written:?}");
}

#[test]
fn sscanf_assigns_the_fields_it_converted() {
    let mut emu = windows_emulator();
    let input = plant(&mut emu, SCRATCH, "12 beef hello");
    let format = plant(&mut emu, SCRATCH + 0x400, "%d %x %s");
    let arglist = SCRATCH + 0x800;
    let out_int = SCRATCH + 0xC00;
    let out_hex = SCRATCH + 0xC10;
    let out_text = SCRATCH + 0xC20;
    let space = emu.state.ram_space();
    for (index, destination) in [out_int, out_hex, out_text].iter().enumerate() {
        emu.state
            .write_space(
                space,
                arglist + index as u64 * 8,
                &destination.to_le_bytes(),
            )
            .expect("va_list");
    }

    let assigned = call(
        &mut emu,
        "__stdio_common_vsscanf",
        &[0, input, 13, format, 0, arglist],
    );

    assert_eq!(assigned, 3, "three conversions, three assignments");
    assert_eq!(
        u32::from_le_bytes(read_back(&mut emu, out_int, 4).try_into().unwrap()),
        12
    );
    assert_eq!(
        u32::from_le_bytes(read_back(&mut emu, out_hex, 4).try_into().unwrap()),
        0xbeef
    );
    assert_eq!(&read_back(&mut emu, out_text, 6), b"hello\0");
}

#[test]
fn vfscanf_reads_from_stdin_and_leaves_unread_bytes_for_next_call() {
    let mut emu = windows_emulator();
    emu.seed_stdin(b"8569 42\n");
    let stdin = call(&mut emu, "__acrt_iob_func", &[0]);
    let format = plant(&mut emu, SCRATCH, "%d");
    let arglist1 = SCRATCH + 0x200;
    let arglist2 = SCRATCH + 0x220;
    let out1 = SCRATCH + 0x300;
    let out2 = SCRATCH + 0x310;
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, arglist1, &out1.to_le_bytes())
        .expect("va_list 1");
    emu.state
        .write_space(space, arglist2, &out2.to_le_bytes())
        .expect("va_list 2");

    let n1 = call(
        &mut emu,
        "__stdio_common_vfscanf",
        &[0, stdin, format, 0, arglist1],
    );
    assert_eq!(n1, 1, "first vfscanf should assign one integer");
    assert_eq!(
        u32::from_le_bytes(read_back(&mut emu, out1, 4).try_into().unwrap()),
        8569
    );

    let n2 = call(
        &mut emu,
        "__stdio_common_vfscanf",
        &[0, stdin, format, 0, arglist2],
    );
    assert_eq!(n2, 1, "second vfscanf should read the remaining integer");
    assert_eq!(
        u32::from_le_bytes(read_back(&mut emu, out2, 4).try_into().unwrap()),
        42
    );
}

/// `EOF`, as the guest's `int` returns it.
const EOF: i32 = -1;

/// `fscanf(stream, format, destinations...)`.
fn vfscanf(emu: &mut Emulator, stream: u64, format: &str, destinations: &[u64]) -> i32 {
    let mut args = options(emu);
    args.push(stream);
    scan(emu, "__stdio_common_vfscanf", args, format, destinations)
}

/// `fscanf_s(stream, format, arguments...)`.
fn vfscanf_s(emu: &mut Emulator, stream: u64, format: &str, arguments: &[u64]) -> i32 {
    let mut args = options(emu);
    args[0] = SCANF_SECURECRT;
    args.push(stream);
    scan(emu, "__stdio_common_vfscanf", args, format, arguments)
}

/// `sscanf_s(input, format, arguments...)`.
fn vsscanf_s(emu: &mut Emulator, input: &str, format: &str, arguments: &[u64]) -> i32 {
    let mut args = options(emu);
    args[0] = SCANF_SECURECRT;
    args.extend([plant(emu, SCRATCH + 0x100, input), 0xffff_ffff]);
    scan(emu, "__stdio_common_vsscanf", args, format, arguments)
}

/// `_CRT_INTERNAL_SCANF_SECURECRT`, the option `<stdio.h>` passes for the
/// `scanf_s` family.
const SCANF_SECURECRT: u64 = 1;

/// Call a `__stdio_common_v*scanf`, whose last arguments are always the
/// format, the locale and the `va_list`.
fn scan(emu: &mut Emulator, function: &str, mut args: Vec<u64>, format: &str, list: &[u64]) -> i32 {
    let format = plant(emu, SCRATCH, format);
    let arglist = SCRATCH + 0x200;
    let slot = usize::from(emu.arch.pointer_size);
    let list: Vec<u8> = list
        .iter()
        .flat_map(|value| value.to_le_bytes()[..slot].to_vec())
        .collect();
    write(emu, arglist, &list);
    args.extend([format, 0, arglist]);
    call(emu, function, &args) as i32
}

/// The `options` argument of a `__stdio_common_v*` function, by slots.
fn options(emu: &Emulator) -> Vec<u64> {
    vec![0; if emu.arch.pointer_size == 4 { 2 } else { 1 }]
}

fn write(emu: &mut Emulator, at: u64, bytes: &[u8]) {
    let space = emu.state.ram_space();
    emu.state.write_space(space, at, bytes).expect("write");
}

fn int_at(emu: &mut Emulator, at: u64) -> i32 {
    i32::from_le_bytes(read_back(emu, at, 4).try_into().unwrap())
}

/// A program that reads a number a line, the way most do: the newline left by
/// one call is space before the next one's number.
#[test]
fn vfscanf_reads_the_next_line_when_the_first_is_used_up() {
    let mut emu = windows_emulator();
    emu.seed_stdin(b"3\n10\r\n\n20\n30\n");
    let stdin = call(&mut emu, "__acrt_iob_func", &[0]);
    let out = SCRATCH + 0x300;
    for expected in [3, 10] {
        assert_eq!(vfscanf(&mut emu, stdin, "%d", &[out]), 1, "{expected}");
        assert_eq!(int_at(&mut emu, out), expected);
    }
    // Two fields on two lines, in one call.
    assert_eq!(vfscanf(&mut emu, stdin, "%d %d", &[out, out + 4]), 2);
    assert_eq!((int_at(&mut emu, out), int_at(&mut emu, out + 4)), (20, 30));

    assert_eq!(call(&mut emu, "feof", &[stdin]), 0);
    assert_eq!(vfscanf(&mut emu, stdin, "%d", &[out]), EOF);
    assert_eq!(call(&mut emu, "feof", &[stdin]), 1);
}

/// The bytes a scan did not use are the ones that were there, whether or not
/// they are text.
#[test]
fn vfscanf_leaves_unused_bytes_as_they_were() {
    let mut emu = windows_emulator();
    emu.seed_stdin(b"7\xff\xfe\xc3!\nabc");
    let stdin = call(&mut emu, "__acrt_iob_func", &[0]);
    let out = SCRATCH + 0x300;
    assert_eq!(vfscanf(&mut emu, stdin, "%d", &[out]), 1);
    assert_eq!(int_at(&mut emu, out), 7);
    assert_eq!(call(&mut emu, "fgetc", &[stdin]), 0xff);
    assert_eq!(vfscanf(&mut emu, stdin, "%s", &[out]), 1);
    assert_eq!(read_back(&mut emu, out, 4), b"\xfe\xc3!\0");
    // A field that does not match stays too.
    assert_eq!(vfscanf(&mut emu, stdin, "%d", &[out]), 0);
    assert_eq!(call(&mut emu, "fgetc", &[stdin]), u64::from(b'a'));
}

#[test]
fn vfscanf_moves_a_file_past_what_it_used() {
    let mut emu = windows_emulator();
    emu.vfs.seed_path("in.txt", b"12\n1.5-2 \xffz".to_vec());
    let path = plant(&mut emu, SCRATCH, "in.txt");
    let mode = plant(&mut emu, SCRATCH + 0x100, "rb");
    let file = call(&mut emu, "fopen", &[path, mode]);
    let out = SCRATCH + 0x300;
    assert_eq!(vfscanf(&mut emu, file, "%d", &[out]), 1);
    assert_eq!(int_at(&mut emu, out), 12);
    assert_eq!(call(&mut emu, "ftell", &[file]), 2);
    // The number ends where a longer one could not go on.
    assert_eq!(vfscanf(&mut emu, file, "%lf%d", &[out, out + 8]), 2);
    assert_eq!(read_back(&mut emu, out, 8), 1.5f64.to_le_bytes());
    assert_eq!(int_at(&mut emu, out + 8), -2);
    assert_eq!(call(&mut emu, "ftell", &[file]), 8);
    assert_eq!(vfscanf(&mut emu, file, "%s", &[out]), 1);
    assert_eq!(read_back(&mut emu, out, 3), b"\xffz\0");
    assert_eq!(vfscanf(&mut emu, file, "%s", &[out]), EOF);
}

/// MSVC's `scanf_s` passes a buffer's size after the buffer. Read as the next
/// destination, the size of a 16-byte name was written to: "page not mapped at
/// 0x10".
#[test]
fn a_secure_scan_takes_the_size_of_a_text_buffer() {
    for mut emu in [windows_emulator(), windows_x86_emulator()] {
        let (text, number) = (SCRATCH + 0x300, SCRATCH + 0x340);
        emu.seed_stdin(b"alice 30\nQ7\n");
        let stdin = call(&mut emu, "__acrt_iob_func", &[0]);
        let arguments = [text, 16, number];
        assert_eq!(vfscanf_s(&mut emu, stdin, "%15s %d", &arguments), 2);
        assert_eq!(read_back(&mut emu, text, 6), b"alice\0");
        assert_eq!(int_at(&mut emu, number), 30);
        // One character needs a buffer of one: `%c` stores no terminator.
        let arguments = [text, 1, number];
        assert_eq!(vfscanf_s(&mut emu, stdin, " %c%d", &arguments), 2);
        assert_eq!(read_back(&mut emu, text, 2), b"Ql");
        assert_eq!(int_at(&mut emu, number), 7);

        // A field that is not stored has neither argument.
        let arguments = [text, 4, number];
        let format = "%*s %*c %s %d";
        assert_eq!(vsscanf_s(&mut emu, "skip x tom 9", format, &arguments), 2);
        assert_eq!(read_back(&mut emu, text, 4), b"tom\0");
        assert_eq!(int_at(&mut emu, number), 9);
    }
}

/// `scanf_s` does not overrun the buffer it was told the size of. The field
/// fails to match, and the buffer holds an empty string.
#[test]
fn a_secure_scan_rejects_text_its_buffer_does_not_hold() {
    let mut emu = windows_emulator();
    let (text, number) = (SCRATCH + 0x300, SCRATCH + 0x340);
    write(&mut emu, text, &[0xEE; 8]);
    write(&mut emu, number, &(-1i32).to_le_bytes());

    // Four characters and their terminator are one too many.
    let arguments = [number, text, 4, number];
    assert_eq!(vsscanf_s(&mut emu, "1 abcd 2", "%d %s %d", &arguments), 1);
    assert_eq!(read_back(&mut emu, text, 1), b"\0");
    assert_eq!(read_back(&mut emu, text + 4, 4), [0xEE; 4]);
    assert_eq!(int_at(&mut emu, number), 1, "the scan ended there");
    assert_eq!(vsscanf_s(&mut emu, "abcd", "%4c", &[text, 3]), 0);
    assert_eq!(read_back(&mut emu, text, 1), b"\0");

    assert_eq!(vsscanf_s(&mut emu, "abcd", "%4c", &[text, 4]), 1);
    assert_eq!(read_back(&mut emu, text, 5), b"abcd\xEE");
    assert_eq!(vsscanf_s(&mut emu, "wxyz", "%s", &[text, 5]), 1);
    assert_eq!(read_back(&mut emu, text, 6), b"wxyz\0\xEE");
}

/// `options` is an `unsigned __int64`. In 32-bit code it takes two argument
/// slots, and reading it as one took the high half for the stream.
#[test]
fn a_32_bit_program_formats_and_scans() {
    let mut emu = windows_x86_emulator();
    let stdin = call(&mut emu, "__acrt_iob_func", &[0]);
    let stdout = call(&mut emu, "__acrt_iob_func", &[1]);
    let (arglist, out) = (SCRATCH + 0x800, SCRATCH + 0xC00);

    // A `double` and a `long long` take two slots of the `va_list`.
    let name = plant(&mut emu, SCRATCH + 0x400, "end");
    let mut list = 42u32.to_le_bytes().to_vec();
    list.extend_from_slice(&1.25f64.to_le_bytes());
    list.extend_from_slice(&(-5_000_000_000i64).to_le_bytes());
    list.extend_from_slice(&(name as u32).to_le_bytes());
    write(&mut emu, arglist, &list);
    let format = plant(&mut emu, SCRATCH, "%d %.2f %lld %s\n");
    let expected = "42 1.25 -5000000000 end\n";

    let before = stream_text(&emu, 1).len();
    let mut args = options(&emu);
    args.extend([stdout, format, 0, arglist]);
    let written = call(&mut emu, "__stdio_common_vfprintf", &args);
    assert_eq!(&stream_text(&emu, 1)[before..], expected);
    assert_eq!(written, expected.len() as u64);

    let mut args = options(&emu);
    args.extend([out, 0x40, format, 0, arglist]);
    let length = call(&mut emu, "__stdio_common_vsprintf", &args);
    assert_eq!(length, expected.len() as u64);
    let text = read_back(&mut emu, out, expected.len() + 1);
    assert_eq!(text, [expected.as_bytes(), b"\0"].concat());

    emu.seed_stdin(b"8569\n17\n");
    for expected in [8569, 17] {
        assert_eq!(vfscanf(&mut emu, stdin, "%d", &[out]), 1);
        assert_eq!(int_at(&mut emu, out), expected);
    }
    assert_eq!(vfscanf(&mut emu, stdin, "%d", &[out]), EOF);

    let input = plant(&mut emu, SCRATCH + 0x400, "0x1f 9");
    let format = plant(&mut emu, SCRATCH, "%x %d");
    let list = [(out as u32).to_le_bytes(), (out as u32 + 4).to_le_bytes()].concat();
    write(&mut emu, arglist, &list);
    let mut args = options(&emu);
    args.extend([input, 0xffff_ffff, format, 0, arglist]);
    assert_eq!(call(&mut emu, "__stdio_common_vsscanf", &args), 2);
    assert_eq!((int_at(&mut emu, out), int_at(&mut emu, out + 4)), (31, 9));
}

// ── Files ───────────────────────────────────────────────────────────────────

/// A file that is not there must not open. A stream for a missing file reads
/// as an empty one, and the program then does its work on nothing and
/// reports success -- which is worse than the failure it already handles.
#[test]
fn fopen_fails_for_a_file_that_is_not_there() {
    let mut emu = windows_emulator();
    let path = plant(&mut emu, SCRATCH, "nowhere.txt");
    let mode = plant(&mut emu, SCRATCH + 0x100, "rb");
    assert_eq!(call(&mut emu, "fopen", &[path, mode]), 0);
}

#[test]
fn a_seeded_file_opens_and_reads_back_what_it_holds() {
    let mut emu = windows_emulator();
    emu.vfs.seed_path("data.bin", b"hello file".to_vec());
    let path = plant(&mut emu, SCRATCH, "data.bin");
    let mode = plant(&mut emu, SCRATCH + 0x100, "rb");

    let stream = call(&mut emu, "fopen", &[path, mode]);
    assert_ne!(stream, 0, "a seeded file did not open");

    let buffer = SCRATCH + 0x1000;
    let items = call(&mut emu, "fread", &[buffer, 1, 10, stream]);
    assert_eq!(items, 10, "fread returns items, not bytes");
    assert_eq!(&read_back(&mut emu, buffer, 10), b"hello file");

    // And the second read finds the cursor where the first left it.
    assert_eq!(call(&mut emu, "fread", &[buffer, 1, 1, stream]), 0);
    assert_eq!(call(&mut emu, "feof", &[stream]), 1);
    assert_eq!(call(&mut emu, "fclose", &[stream]), 0);
}

#[test]
fn fwrite_to_stdout_is_the_same_stream_printf_uses() {
    let mut emu = windows_emulator();
    let stdout = call(&mut emu, "__acrt_iob_func", &[1]);
    let text = plant(&mut emu, SCRATCH, "direct");
    let before = stream_text(&emu, 1).len();

    let items = call(&mut emu, "fwrite", &[text, 1, 6, stdout]);

    assert_eq!(items, 6);
    assert!(stream_text(&emu, 1)[before..].contains("direct"));
}

#[test]
fn puts_adds_the_newline_and_fputs_does_not() {
    let mut emu = windows_emulator();
    let stdout = call(&mut emu, "__acrt_iob_func", &[1]);
    let text = plant(&mut emu, SCRATCH, "line");

    let before = stream_text(&emu, 1).len();
    call(&mut emu, "puts", &[text]);
    let after_puts = stream_text(&emu, 1);
    assert_eq!(&after_puts[before..], "line\n");

    let before = after_puts.len();
    call(&mut emu, "fputs", &[text, stdout]);
    assert_eq!(&stream_text(&emu, 1)[before..], "line");
}

// ── The string functions ────────────────────────────────────────────────────

#[test]
fn the_string_comparisons_answer_what_c_answers() {
    let mut emu = windows_emulator();
    let abc = plant(&mut emu, SCRATCH, "abc");
    let abd = plant(&mut emu, SCRATCH + 0x100, "abd");
    let abc_again = plant(&mut emu, SCRATCH + 0x200, "abc");

    assert_eq!(call(&mut emu, "strcmp", &[abc, abc_again]) as i64, 0);
    assert!((call(&mut emu, "strcmp", &[abc, abd]) as i64) < 0);
    assert!((call(&mut emu, "strcmp", &[abd, abc]) as i64) > 0);
    // The first two characters are equal, so a bounded compare says equal.
    assert_eq!(call(&mut emu, "strncmp", &[abc, abd, 2]) as i64, 0);
    assert!((call(&mut emu, "strncmp", &[abc, abd, 3]) as i64) < 0);

    let left = plant(&mut emu, SCRATCH + 0x300, "\x01\x02\x03");
    let right = plant(&mut emu, SCRATCH + 0x400, "\x01\x02\x04");
    assert_eq!(call(&mut emu, "memcmp", &[left, right, 2]) as i64, 0);
    assert!((call(&mut emu, "memcmp", &[left, right, 3]) as i64) < 0);
}

#[test]
fn the_string_searches_find_the_right_occurrence() {
    let mut emu = windows_emulator();
    let path = plant(&mut emu, SCRATCH, "a/b/c.txt");

    // A path split wants the *last* separator; a scheme check wants the first.
    assert_eq!(call(&mut emu, "strrchr", &[path, b'/' as u64]), path + 3);
    assert_eq!(call(&mut emu, "strchr", &[path, b'/' as u64]), path + 1);
    assert_eq!(call(&mut emu, "strchr", &[path, b'?' as u64]), 0);

    let needle = plant(&mut emu, SCRATCH + 0x100, "b/c");
    assert_eq!(call(&mut emu, "strstr", &[path, needle]), path + 2);
    let missing = plant(&mut emu, SCRATCH + 0x200, "zz");
    assert_eq!(call(&mut emu, "strstr", &[path, missing]), 0);
}

/// `strncpy` pads to `n` with NULs and does not terminate a truncated copy.
/// Both halves are what callers depend on, and both are easy to get wrong.
#[test]
fn strncpy_pads_and_truncates_the_way_c_does() {
    let mut emu = windows_emulator();
    let source = plant(&mut emu, SCRATCH, "ab");
    let destination = SCRATCH + 0x1000;
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, destination, b"ZZZZZZ")
        .expect("poison");

    call(&mut emu, "strncpy", &[destination, source, 5]);
    assert_eq!(&read_back(&mut emu, destination, 6), b"ab\0\0\0Z");

    let long = plant(&mut emu, SCRATCH + 0x100, "abcdef");
    call(&mut emu, "strncpy", &[destination, long, 3]);
    assert_eq!(
        &read_back(&mut emu, destination, 4),
        b"abc\0",
        "a truncated strncpy must not write a terminator of its own"
    );
}

// ── The rest of the list ────────────────────────────────────────────────────

#[test]
fn getsysteminfo_describes_a_machine_this_emulator_can_be() {
    let mut emu = windows_emulator();
    let info = SCRATCH + 0x1000;
    call(&mut emu, "GetSystemInfo", &[info]);
    let bytes = read_back(&mut emu, info, 40);

    let page_size = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let processors = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    assert_eq!(page_size, 0x1000);
    assert_eq!(
        processors, 1,
        "claiming more processors than this emulator runs invites a program \
         to start threads that never make progress"
    );
}

#[test]
fn errno_is_one_cell_the_program_can_read_back() {
    let mut emu = windows_emulator();
    let cell = call(&mut emu, "_errno", &[]);
    assert_ne!(cell, 0, "_errno answered with a null pointer");
    assert_eq!(
        call(&mut emu, "_errno", &[]),
        cell,
        "two calls named two different cells"
    );

    // A failed call has to be visible through it.
    let path = plant(&mut emu, SCRATCH, "nowhere.txt");
    call(&mut emu, "_access", &[path, 0]);
    let errno = u32::from_le_bytes(read_back(&mut emu, cell, 4).try_into().unwrap());
    assert_eq!(errno, 2, "ENOENT was not reported through errno");
}

/// A fixed clock, because a replay has to read the same one.
#[test]
fn time_is_the_same_on_every_run() {
    let mut emu = windows_emulator();
    let cell = SCRATCH + 0x1000;
    let returned = call(&mut emu, "_time64", &[cell]);
    assert_ne!(returned, 0);
    assert_eq!(
        u64::from_le_bytes(read_back(&mut emu, cell, 8).try_into().unwrap()),
        returned,
        "the value written through the pointer is not the value returned"
    );
    assert_eq!(call(&mut emu, "_time64", &[0]), returned);
}

// ── Standard input ──────────────────────────────────────────────────────────

/// With no mock, a console read is end-of-file -- never the host's stdin.
///
/// It used to read the host's. A sweep of real programs run as a background
/// job sat for twenty minutes at no CPU: lua and duktape had reached their
/// REPL prompt and were waiting on a pipe nobody would ever write to. If this
/// regresses under a harness whose stdin is open, the test does not fail; it
/// hangs -- and the flag assertion is there so a regression in the default
/// fails loudly instead.
#[test]
fn a_console_read_with_no_mock_is_end_of_file() {
    let mut emu = windows_emulator();
    assert!(
        !emu.host_stdin,
        "a library emulator must not read its host's stdin unless asked"
    );

    let handle = call(&mut emu, "GetStdHandle", &[(-10i64) as u64]);
    let buffer = SCRATCH + 0x1000;
    let count = SCRATCH + 0x1100;
    let ok = call(&mut emu, "ReadFile", &[handle, buffer, 64, count, 0]);

    assert_eq!(ok, 1, "end-of-file is a successful read of nothing");
    assert_eq!(
        u32::from_le_bytes(read_back(&mut emu, count, 4).try_into().unwrap()),
        0
    );
}

/// And a mock still arrives, through every path that reads stdin.
#[test]
fn mocked_input_reaches_readfile_and_fgets_alike() {
    let mut emu = windows_emulator();
    emu.seed_stdin(b"ab\ncd\n");

    let handle = call(&mut emu, "GetStdHandle", &[(-10i64) as u64]);
    let buffer = SCRATCH + 0x1000;
    let count = SCRATCH + 0x1100;
    call(&mut emu, "ReadFile", &[handle, buffer, 3, count, 0]);
    assert_eq!(&read_back(&mut emu, buffer, 3), b"ab\n");

    let stdin = call(&mut emu, "__acrt_iob_func", &[0]);
    let line = SCRATCH + 0x1200;
    assert_eq!(call(&mut emu, "fgets", &[line, 16, stdin]), line);
    assert_eq!(&read_back(&mut emu, line, 4), b"cd\n\0");
}

/// The console is standard input too: a replay's values reach it, and a byte
/// read on one run is the same variable on the next.
#[test]
fn a_replay_gives_its_values_to_the_console() {
    use fission_emulator::ConcolicPathState;
    use fission_emulator::observe::ShadowMode;

    let mut emu = windows_emulator();
    emu.set_shadow_mode(ShadowMode::Symbolic);
    emu.seed_stdin(b"ab");
    let start = ConcolicPathState::capture(&emu).expect("checkpoint");
    let buffer = SCRATCH + 0x1000;
    let mut run = |values: &[(usize, u8)]| {
        start.restore(&mut emu).expect("restore");
        emu.set_symbolic_stdin_overrides(values.iter().copied().collect());
        let handle = call(&mut emu, "GetStdHandle", &[(-10i64) as u64]);
        let count = SCRATCH + 0x1100;
        call(&mut emu, "ReadConsoleA", &[handle, buffer, 2, count, 0]);
        let ram = emu.state.ram_space();
        let shadow = [0, 1].map(|at| emu.state.get_shadow_memory(ram, buffer + at));
        (read_back(&mut emu, buffer, 2), shadow)
    };

    let (bytes, variables) = run(&[]);
    assert_eq!(bytes, b"ab");
    assert!(variables.iter().all(Option::is_some));
    assert_eq!(run(&[(1, b'z')]), (b"az".to_vec(), variables));
}

// ── The command line, in both encodings ─────────────────────────────────────

/// UTF-16 units from guest memory up to the NUL.
fn read_wide_text(emu: &mut Emulator, at: u64) -> String {
    let mut units = Vec::new();
    for i in 0..256u64 {
        let pair = read_back(emu, at + i * 2, 2);
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16_lossy(&units)
}

fn read_pointer(emu: &mut Emulator, at: u64) -> u64 {
    u64::from_le_bytes(read_back(emu, at, 8).try_into().unwrap())
}

/// A `wmain` program reads `argv[0]` as UTF-16. Handed the narrow vector,
/// `"program.exe"` read as three CJK characters and whatever followed, and
/// libdeflate's gzip driver took that for a file operand.
#[test]
fn a_wmain_program_gets_utf16_argv() {
    let mut emu = windows_emulator();
    let argc_out = SCRATCH + 0x1000;
    let argv_out = SCRATCH + 0x1010;
    let envp_out = SCRATCH + 0x1020;

    call(
        &mut emu,
        "__wgetmainargs",
        &[argc_out, argv_out, envp_out, 0, 0],
    );

    let argv = read_pointer(&mut emu, argv_out);
    let argv0 = read_pointer(&mut emu, argv);
    assert_eq!(read_wide_text(&mut emu, argv0), "program.exe");
    assert_eq!(
        read_pointer(&mut emu, argv + 8),
        0,
        "argv is not terminated"
    );
    let envp = read_pointer(&mut emu, envp_out);
    assert_eq!(read_pointer(&mut emu, envp), 0, "environment is not empty");

    // And the `__p___wargv` accessor names the same vector.
    let cell = call(&mut emu, "__p___wargv", &[]);
    assert_eq!(read_pointer(&mut emu, cell), argv);
}

/// The narrow side is unchanged by it.
#[test]
fn a_main_program_still_gets_narrow_argv() {
    let mut emu = windows_emulator();
    let argc_out = SCRATCH + 0x1000;
    let argv_out = SCRATCH + 0x1010;
    let envp_out = SCRATCH + 0x1020;

    call(
        &mut emu,
        "__getmainargs",
        &[argc_out, argv_out, envp_out, 0, 0],
    );

    let argv = read_pointer(&mut emu, argv_out);
    let argv0 = read_pointer(&mut emu, argv);
    assert_eq!(&read_back(&mut emu, argv0, 12), b"program.exe\0");
    let wide_cell = call(&mut emu, "__p___wargv", &[]);
    assert_ne!(
        argv,
        read_pointer(&mut emu, wide_cell),
        "the narrow and wide vectors are the same storage again"
    );
}

// ── stat and fstat ──────────────────────────────────────────────────────────

fn stat_mode(emu: &mut Emulator, buffer: u64) -> u16 {
    u16::from_le_bytes(read_back(emu, buffer + 6, 2).try_into().unwrap())
}

/// An open descriptor exists. `_fstat64` used to share `_stat64`'s "nothing
/// exists", so stdin failed it -- and libdeflate's gzip driver stats stdin
/// before reading it.
#[test]
fn fstat_of_a_standard_stream_is_a_character_device() {
    let mut emu = windows_emulator();
    let buffer = SCRATCH + 0x1000;
    for fd in 0..3u64 {
        assert_eq!(call(&mut emu, "_fstat64", &[fd, buffer]), 0, "fd {fd}");
        assert_eq!(stat_mode(&mut emu, buffer) & 0xF000, 0x2000, "fd {fd}");
    }
    assert_eq!(
        call(&mut emu, "_fstat64", &[42, buffer]) as i64,
        -1,
        "a descriptor that was never opened must not stat"
    );
}

#[test]
fn stat_of_a_seeded_file_reports_its_size_in_both_layouts() {
    let mut emu = windows_emulator();
    emu.vfs.seed_path("data.bin", b"hello file".to_vec());
    let path = plant(&mut emu, SCRATCH, "data.bin");
    let buffer = SCRATCH + 0x1000;

    assert_eq!(call(&mut emu, "_stat64", &[path, buffer]), 0);
    assert_eq!(stat_mode(&mut emu, buffer) & 0xF000, 0x8000);
    assert_eq!(
        u64::from_le_bytes(read_back(&mut emu, buffer + 24, 8).try_into().unwrap()),
        10,
        "_stat64 carries a 64-bit size at offset 24"
    );

    assert_eq!(call(&mut emu, "_stat64i32", &[path, buffer]), 0);
    assert_eq!(
        u32::from_le_bytes(read_back(&mut emu, buffer + 20, 4).try_into().unwrap()),
        10,
        "_stat64i32 carries a 32-bit size at offset 20"
    );

    let missing = plant(&mut emu, SCRATCH + 0x100, "nowhere.bin");
    assert_eq!(call(&mut emu, "_stat64", &[missing, buffer]) as i64, -1);
}

/// A `-municode` program prints its own name with `%ls`.
#[test]
fn printf_reads_ls_as_a_wide_string() {
    let mut emu = windows_emulator();
    let stderr = call(&mut emu, "__acrt_iob_func", &[2]);
    let wide: Vec<u8> = "program.exe\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, SCRATCH + 0x400, &wide)
        .expect("wide text");

    vfprintf(
        &mut emu,
        stderr,
        "%ls: %S|%lc\n",
        &[SCRATCH + 0x400, SCRATCH + 0x400, 0x4E2D],
    );

    assert!(
        stream_text(&emu, 2).contains("program.exe: program.exe|中"),
        "stderr holds {:?}",
        stream_text(&emu, 2)
    );
}

// ── memset and memcpy ───────────────────────────────────────────────────────

/// `memset(dst, c, n)` fills `n` bytes with `c`. It used to share
/// `RtlZeroMemory(dst, len)`'s handler, which read the fill byte as the
/// length: `memset(t, 0xFF, 8)` wrote 255 zeros. duktape marks every slot of
/// a hash table empty with exactly that call, then probed it forever.
#[test]
fn memset_fills_with_the_byte_it_was_given_for_the_length_it_was_given() {
    let mut emu = windows_emulator();
    let at = SCRATCH + 0x1000;
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, at, &[0x11u8; 16])
        .expect("poison");

    let returned = call(&mut emu, "memset", &[at, 0xFF, 8]);

    assert_eq!(returned, at, "memset returns its destination");
    assert_eq!(
        read_back(&mut emu, at, 16),
        [[0xFFu8; 8], [0x11u8; 8]].concat(),
        "eight 0xFF bytes and nothing past them"
    );
}

#[test]
fn memcpy_and_memmove_return_the_destination() {
    let mut emu = windows_emulator();
    let src = plant(&mut emu, SCRATCH, "abcdef");
    let dst = SCRATCH + 0x1000;
    for name in ["memcpy", "memmove"] {
        assert_eq!(call(&mut emu, name, &[dst, src, 6]), dst, "{name}");
        assert_eq!(&read_back(&mut emu, dst, 6), b"abcdef", "{name}");
    }
}

// ── The math library ────────────────────────────────────────────────────────

fn set_double(emu: &mut Emulator, register: &str, value: f64) {
    emu.write_register_u64(register, value.to_bits())
        .expect("xmm register");
}

fn returned_double(emu: &mut Emulator) -> f64 {
    f64::from_bits(emu.read_register_u64("XMM0_Qa").expect("xmm0"))
}

/// A `double` comes back in XMM0, not RAX. Answered the way every other
/// stub answers -- zero in RAX -- the guest reads whatever the last
/// floating-point operation left in XMM0. duktape called `trunc` nine times
/// before its first prompt.
#[test]
fn math_results_come_back_in_xmm0() {
    let mut emu = windows_emulator();
    let cases: &[(&str, f64, f64)] = &[
        ("trunc", -2.75, -2.0),
        ("floor", -2.25, -3.0),
        ("ceil", -2.75, -2.0),
        ("sqrt", 81.0, 9.0),
        ("cbrt", -27.0, -3.0),
        ("log2", 1024.0, 10.0),
        ("fabs", -0.5, 0.5),
    ];
    for (name, x, want) in cases {
        set_double(&mut emu, "XMM0_Qa", 12345.0); // what a stale value looks like
        set_double(&mut emu, "XMM0_Qa", *x);
        call(&mut emu, name, &[]);
        assert_eq!(returned_double(&mut emu), *want, "{name}({x})");
    }
}

/// Two `double` arguments are XMM0 and XMM1, and C's `fmod` keeps the
/// dividend's sign.
#[test]
fn binary_math_reads_both_xmm_arguments() {
    let mut emu = windows_emulator();
    let cases: &[(&str, f64, f64, f64)] = &[
        ("pow", 2.0, 10.0, 1024.0),
        ("fmod", -7.0, 3.0, -1.0),
        ("fmod", 7.0, -3.0, 1.0),
        ("atan2", 0.0, -1.0, std::f64::consts::PI),
    ];
    for (name, x, y, want) in cases {
        set_double(&mut emu, "XMM0_Qa", *x);
        set_double(&mut emu, "XMM1_Qa", *y);
        call(&mut emu, name, &[]);
        assert_eq!(returned_double(&mut emu), *want, "{name}({x}, {y})");
    }
}

/// `frexp(x, &exp)`: the pointer is the second *positional* argument, so it
/// is in RDX even though the first went in XMM0.
#[test]
fn frexp_splits_into_mantissa_and_exponent() {
    let mut emu = windows_emulator();
    let exp_at = SCRATCH + 0x1000;
    set_double(&mut emu, "XMM0_Qa", 8.0);
    call(&mut emu, "frexp", &[0, exp_at]);
    assert_eq!(returned_double(&mut emu), 0.5);
    assert_eq!(
        i32::from_le_bytes(read_back(&mut emu, exp_at, 4).try_into().unwrap()),
        4
    );
}

/// `strtod` answers where the number ended, and a caller learns "not a
/// number" from `end == text`. Both halves are checked.
#[test]
fn strtod_parses_the_longest_numeric_prefix_and_says_where_it_stopped() {
    let mut emu = windows_emulator();
    let end_at = SCRATCH + 0x1000;
    let cases: &[(&str, f64, u64)] = &[
        ("  12.25abc", 12.25, 7),
        ("0x1.8p3", 12.0, 7),
        ("1e", 1.0, 1),
        ("-Infinity", f64::NEG_INFINITY, 9),
        ("abc", 0.0, 0),
    ];
    for (text, want, consumed) in cases {
        let at = plant(&mut emu, SCRATCH, text);
        call(&mut emu, "strtod", &[at, end_at]);
        assert_eq!(returned_double(&mut emu), *want, "strtod({text:?})");
        let end = u64::from_le_bytes(read_back(&mut emu, end_at, 8).try_into().unwrap());
        assert_eq!(end - at, *consumed, "strtod({text:?}) end pointer");
    }
}

// ── One clock ───────────────────────────────────────────────────────────────

/// `SystemTimeToFileTime` for the instant `_time64` reports, which is also
/// the base `GetSystemTimeAsFileTime` counts from. These were two clocks a
/// year apart.
#[test]
fn filetime_and_time_t_describe_the_same_instant() {
    let mut emu = windows_emulator();

    let time_t = call(&mut emu, "_time64", &[0]);

    // SYSTEMTIME for 2026-01-01 00:00:00.000.
    let system = SCRATCH + 0x1000;
    let mut fields = Vec::new();
    for value in [2026u16, 1, 4, 1, 0, 0, 0, 0] {
        fields.extend_from_slice(&value.to_le_bytes());
    }
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, system, &fields)
        .expect("systemtime");
    let file = SCRATCH + 0x1100;
    assert_eq!(call(&mut emu, "SystemTimeToFileTime", &[system, file]), 1);
    let converted = u64::from_le_bytes(read_back(&mut emu, file, 8).try_into().unwrap());
    assert_eq!(
        converted / 10_000_000 - 11_644_473_600,
        time_t,
        "SystemTimeToFileTime and _time64 disagree about 2026-01-01"
    );

    let now = SCRATCH + 0x1200;
    call(&mut emu, "GetSystemTimeAsFileTime", &[now]);
    let now = u64::from_le_bytes(read_back(&mut emu, now, 8).try_into().unwrap());
    let seconds_apart = (now / 10_000_000 - 11_644_473_600) as i64 - time_t as i64;
    assert!(
        (0..3600).contains(&seconds_apart),
        "GetSystemTimeAsFileTime is {seconds_apart}s from _time64"
    );
}

#[test]
fn an_impossible_systemtime_fails_the_conversion() {
    let mut emu = windows_emulator();
    let system = SCRATCH + 0x1000;
    let mut fields = Vec::new();
    for value in [2026u16, 13, 0, 1, 0, 0, 0, 0] {
        fields.extend_from_slice(&value.to_le_bytes());
    }
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, system, &fields)
        .expect("systemtime");
    assert_eq!(
        call(
            &mut emu,
            "SystemTimeToFileTime",
            &[system, SCRATCH + 0x1100]
        ),
        0,
        "month 13 converted"
    );
}

// ── setjmp and longjmp ──────────────────────────────────────────────────────

/// Call a stub and hand back what the dispatcher decided, for the one stub
/// that does not simply return.
fn dispatch_raw(emu: &mut Emulator, name: &str) -> fission_emulator::os::env::HleResult {
    let os = std::mem::replace(&mut emu.os, std::sync::Arc::new(BareMetalEnv::new()));
    let result = os.dispatch_hle(emu, name).expect("dispatch");
    emu.os = os;
    result
}

/// `longjmp` returns from the `setjmp` a second time: callee-saved registers
/// as they were, the stack pointer `setjmp`'s caller had, control at
/// `setjmp`'s return address, and the value given.
///
/// It used to fall through to the generic miss and return zero. Both script
/// engines in the corpus report errors this way; duktape aborted and Lua
/// spun for two hundred million instructions.
#[test]
fn longjmp_returns_from_setjmp_again_with_the_saved_state() {
    let mut emu = windows_emulator();
    let buf = SCRATCH + 0x1000;
    let space = emu.state.ram_space();

    // A `call setjmp` just happened: the return address is on top of the stack.
    let sp = emu.read_register_u64("RSP").expect("rsp") - 0x100;
    emu.write_register_u64("RSP", sp).expect("rsp");
    const RETURN_TO: u64 = 0x1400_0DEAD;
    emu.state
        .write_space(space, sp, &RETURN_TO.to_le_bytes())
        .expect("return address");
    for (register, value) in [
        ("RBX", 0x11u64),
        ("RBP", 0x22),
        ("RSI", 0x33),
        ("R12", 0x44),
        ("R15", 0x55),
    ] {
        emu.write_register_u64(register, value).expect("register");
    }
    emu.write_register_u64("XMM6_Qa", 0x6666).expect("xmm6");
    emu.write_register_u64("XMM15_Qb", 0xF0F0).expect("xmm15");

    emu.write_register_u64("RCX", buf).expect("arg");
    assert!(matches!(
        dispatch_raw(&mut emu, "__intrinsic_setjmpex"),
        fission_emulator::os::env::HleResult::Continue
    ));
    assert_eq!(
        emu.read_register_u64("RAX").unwrap(),
        0,
        "the first return is zero"
    );

    // The program runs on and clobbers everything.
    for register in ["RBX", "RBP", "RSI", "R12", "R15", "XMM6_Qa", "XMM15_Qb"] {
        emu.write_register_u64(register, 0xBAD).expect("clobber");
    }
    emu.write_register_u64("RSP", sp - 0x800)
        .expect("deeper stack");

    emu.write_register_u64("RCX", buf).expect("arg");
    emu.write_register_u64("RDX", 7).expect("value");
    let result = dispatch_raw(&mut emu, "longjmp");

    assert!(
        matches!(result, fission_emulator::os::env::HleResult::JumpTo(pc) if pc == RETURN_TO),
        "longjmp must land on setjmp's return address"
    );
    assert_eq!(emu.read_register_u64("RAX").unwrap(), 7);
    assert_eq!(
        emu.read_register_u64("RSP").unwrap(),
        sp + 8,
        "the stack pointer setjmp's caller had after the call returned"
    );
    for (register, value) in [
        ("RBX", 0x11u64),
        ("RBP", 0x22),
        ("RSI", 0x33),
        ("R12", 0x44),
        ("R15", 0x55),
        ("XMM6_Qa", 0x6666),
        ("XMM15_Qb", 0xF0F0),
    ] {
        assert_eq!(
            emu.read_register_u64(register).unwrap(),
            value,
            "{register}"
        );
    }
}

/// C forbids `longjmp` from making `setjmp` return zero: that would read as
/// "first time through" and run the protected code again.
#[test]
fn longjmp_with_zero_returns_one() {
    let mut emu = windows_emulator();
    let buf = SCRATCH + 0x1000;
    let sp = emu.read_register_u64("RSP").unwrap() - 0x100;
    emu.write_register_u64("RSP", sp).unwrap();
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, sp, &0x1400_0BEEFu64.to_le_bytes())
        .unwrap();

    emu.write_register_u64("RCX", buf).unwrap();
    dispatch_raw(&mut emu, "_setjmp");
    emu.write_register_u64("RCX", buf).unwrap();
    emu.write_register_u64("RDX", 0).unwrap();
    dispatch_raw(&mut emu, "longjmp");
    assert_eq!(emu.read_register_u64("RAX").unwrap(), 1);
}

#[test]
fn the_span_functions_measure_the_right_prefix() {
    let mut emu = windows_emulator();
    let text = plant(&mut emu, SCRATCH, "0x1f.8p3");
    let hex = plant(&mut emu, SCRATCH + 0x100, "0123456789abcdefx");
    let marks = plant(&mut emu, SCRATCH + 0x200, ".pP");
    let nan_letters = plant(&mut emu, SCRATCH + 0x300, "nN");

    assert_eq!(call(&mut emu, "strspn", &[text, hex]), 4, "\"0x1f\" is hex");
    assert_eq!(
        call(&mut emu, "strcspn", &[text, marks]),
        4,
        "up to the '.'"
    );
    assert_eq!(call(&mut emu, "strpbrk", &[text, marks]), text + 4);
    // Lua refuses "inf"/"nan" by asking this; a number has neither letter.
    assert_eq!(call(&mut emu, "strpbrk", &[text, nan_letters]), 0);
}

// ── Character classes ───────────────────────────────────────────────────────

/// Lua's `tonumber` asks `isalpha`; answered with zero, no character was a
/// letter.
#[test]
fn the_character_classes_answer_in_the_c_locale() {
    let mut emu = windows_emulator();
    let yes = |emu: &mut Emulator, name: &str, c: u8| call(emu, name, &[c as u64]) != 0;

    assert!(yes(&mut emu, "isalpha", b'x'));
    assert!(!yes(&mut emu, "isalpha", b'7'));
    assert!(yes(&mut emu, "isxdigit", b'F'));
    assert!(!yes(&mut emu, "isxdigit", b'g'));
    // Vertical tab is space in C and not in Rust's `is_ascii_whitespace`.
    assert!(yes(&mut emu, "isspace", 0x0B));
    assert!(yes(&mut emu, "ispunct", b'%'));
    // EOF is in no class, and a byte above 0x7F is not a letter in "C".
    assert_eq!(call(&mut emu, "isalpha", &[(-1i64) as u64]), 0);
    assert!(!yes(&mut emu, "isalpha", 0xE9));

    assert_eq!(call(&mut emu, "toupper", &[b'q' as u64]), b'Q' as u64);
    assert_eq!(call(&mut emu, "tolower", &[b'7' as u64]), b'7' as u64);
    assert_eq!(
        call(&mut emu, "toupper", &[(-1i64) as u64]) as i64,
        -1,
        "toupper(EOF) is EOF"
    );
}

// ── The data model and the locale ───────────────────────────────────────────

/// Windows is LLP64: `%ld` reads a 32-bit `long` even on a 64-bit guest. A
/// C89-configured Lua keeps its integers in a `long`, and `math.floor(-2.5)`
/// printed as 4294967293. The upper half of the slot is whatever the caller
/// left there, so it is poisoned here.
#[test]
fn a_long_is_thirty_two_bits_on_windows() {
    let mut emu = windows_emulator();
    let stdout = call(&mut emu, "__acrt_iob_func", &[1]);
    let before = stream_text(&emu, 1).len();

    vfprintf(
        &mut emu,
        stdout,
        "%ld|%lu|%lld\n",
        &[0xDEAD_BEEF_FFFF_FFFD, 0x1234_5678_FFFF_FFFF, (-3i64) as u64],
    );

    assert_eq!(
        &stream_text(&emu, 1)[before..],
        "-3|4294967295|-3\n",
        "long is 32 bits under LLP64; long long is still 64"
    );
}

/// The C locale's `decimal_point` is ".". Lua appends it to a float that
/// prints like an integer, and with a null `localeconv` `2^10` became `1024 0`.
#[test]
fn localeconv_describes_the_c_locale() {
    let mut emu = windows_emulator();
    let lconv = call(&mut emu, "localeconv", &[]);
    assert_ne!(lconv, 0, "localeconv answered with null");

    let decimal_point = read_pointer(&mut emu, lconv);
    assert_eq!(&read_back(&mut emu, decimal_point, 2), b".\0");
    let thousands_sep = read_pointer(&mut emu, lconv + 8);
    assert_eq!(
        read_back(&mut emu, thousands_sep, 1),
        [0],
        "no thousands separator"
    );
    assert_eq!(
        read_back(&mut emu, lconv + 80, 1),
        [127],
        "int_frac_digits is CHAR_MAX: not available in this locale"
    );
    let wide_decimal_point = read_pointer(&mut emu, lconv + 88);
    assert_eq!(
        &read_back(&mut emu, wide_decimal_point, 4),
        &[b'.', 0, 0, 0]
    );
}

#[test]
fn virtual_query_64bit_struct_offsets_and_region_size() {
    let mut emu = windows_emulator();
    // Allocate 0x2000 bytes at 0x4000_0000 via VirtualAlloc
    let base = call(
        &mut emu,
        "VirtualAlloc",
        &[0x4000_0000, 0x2000, 0x1000, 0x04],
    );
    assert_eq!(base, 0x4000_0000);

    // Call VirtualQuery on unaligned address 0x4000_0123
    let mbi_buf = SCRATCH + 0x100;
    let ret = call(&mut emu, "VirtualQuery", &[0x4000_0123, mbi_buf, 48]);
    assert_eq!(ret, 48);

    let bytes = read_back(&mut emu, mbi_buf, 48);
    let base_address = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let alloc_base = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let alloc_protect = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let region_size = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let state = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    let protect = u32::from_le_bytes(bytes[36..40].try_into().unwrap());
    let mem_type = u32::from_le_bytes(bytes[40..44].try_into().unwrap());

    assert_eq!(
        base_address, 0x4000_0000,
        "BaseAddress must be aligned to page"
    );
    assert_eq!(alloc_base, 0x4000_0000);
    assert_eq!(alloc_protect, 0x04, "PAGE_READWRITE");
    assert_eq!(region_size, 0x2000);
    assert_eq!(state, 0x1000, "MEM_COMMIT");
    assert_eq!(protect, 0x04, "PAGE_READWRITE");
    assert_eq!(mem_type, 0x20000, "MEM_PRIVATE");
}

#[test]
fn virtual_query_clamps_to_caller_buffer_length() {
    let mut emu = windows_emulator();
    let mbi_buf = SCRATCH + 0x200;
    let ret = call(&mut emu, "VirtualQuery", &[SCRATCH, mbi_buf, 16]);
    assert_eq!(ret, 16);
}

#[test]
fn virtual_query_32bit_struct_offsets_and_size() {
    let mut emu = windows_emulator();
    emu.arch.pointer_size = 4;

    let mbi_buf = SCRATCH + 0x300;
    let ret = call(&mut emu, "VirtualQuery", &[SCRATCH + 0x50, mbi_buf, 28]);
    assert_eq!(ret, 28);

    let bytes = read_back(&mut emu, mbi_buf, 28);
    let base_address = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let alloc_base = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let alloc_protect = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let region_size = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let state = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let protect = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let mem_type = u32::from_le_bytes(bytes[24..28].try_into().unwrap());

    assert_eq!(base_address, SCRATCH as u32, "aligned page address");
    assert_eq!(alloc_base, SCRATCH as u32);
    assert_eq!(alloc_protect, 0x04, "PAGE_READWRITE");
    assert_eq!(region_size, 0x4000);
    assert_eq!(state, 0x1000, "MEM_COMMIT");
    assert_eq!(protect, 0x04, "PAGE_READWRITE");
    assert_eq!(mem_type, 0x20000, "MEM_PRIVATE");
}

#[test]
fn virtual_free_mem_release_with_size_zero_unmaps_region() {
    let mut emu = windows_emulator();
    let alloc_addr = 0x5000_0000u64;
    let base = call(
        &mut emu,
        "VirtualAlloc",
        &[alloc_addr, 0x3000, 0x1000, 0x04],
    );
    assert_eq!(base, alloc_addr);
    assert!(emu.state.page_map.is_mapped(alloc_addr));

    // Free with MEM_RELEASE (0x8000) and dwSize = 0 per MSDN
    let ret = call(&mut emu, "VirtualFree", &[alloc_addr, 0, 0x8000]);
    assert_eq!(ret, 1);
    assert!(!emu.state.page_map.is_mapped(alloc_addr));

    // VirtualQuery on the released page should now report MEM_FREE
    let mbi_buf = SCRATCH + 0x400;
    let ret = call(&mut emu, "VirtualQuery", &[alloc_addr, mbi_buf, 48]);
    assert_eq!(ret, 48);
    let bytes = read_back(&mut emu, mbi_buf, 48);
    let state = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    assert_eq!(state, 0x10000, "MEM_FREE after release");
}

#[test]
fn fseek_past_eof_allows_positioning_and_write_zero_pads() {
    let mut emu = windows_emulator();
    emu.vfs.seed_path("seek_test.bin", b"hello".to_vec());
    let path = plant(&mut emu, SCRATCH, "seek_test.bin");
    let mode = plant(&mut emu, SCRATCH + 0x100, "rb+");

    let stream = call(&mut emu, "fopen", &[path, mode]);
    assert_ne!(stream, 0);

    // Seek past EOF (SEEK_END = 2, offset = 5 -> target = 5 + 5 = 10)
    let res = call(&mut emu, "fseek", &[stream, 5, 2]);
    assert_eq!(res, 0, "fseek past EOF should succeed");

    // ftell should return 10
    let pos = call(&mut emu, "ftell", &[stream]);
    assert_eq!(pos, 10, "ftell should report past-EOF position");

    // feof should be false before any read
    assert_eq!(
        call(&mut emu, "feof", &[stream]),
        0,
        "feof must be false after seek"
    );

    // Write 3 bytes at pos 10
    let text = plant(&mut emu, SCRATCH + 0x200, "end");
    let written = call(&mut emu, "fwrite", &[text, 1, 3, stream]);
    assert_eq!(written, 3);

    // File content should now be "hello\0\0\0\0\0end" (13 bytes)
    let fd = 3; // first opened file
    let content = emu.vfs.files.get(&fd).unwrap().content.clone();
    assert_eq!(content.as_slice(), b"hello\0\0\0\0\0end");

    assert_eq!(call(&mut emu, "fclose", &[stream]), 0);
}

#[test]
fn fseek_negative_offset_and_invalid_origin_fail_with_einval() {
    let mut emu = windows_emulator();
    emu.vfs.seed_path("seek_err.bin", b"hello".to_vec());
    let path = plant(&mut emu, SCRATCH, "seek_err.bin");
    let mode = plant(&mut emu, SCRATCH + 0x100, "rb");

    let stream = call(&mut emu, "fopen", &[path, mode]);
    assert_ne!(stream, 0);

    // Negative target (SEEK_SET = 0, offset = -5)
    let res = call(&mut emu, "fseek", &[stream, (-5i64) as u64, 0]);
    assert_ne!(res, 0, "negative seek should fail");
    let errno_ptr = call(&mut emu, "_errno", &[]);
    let errno = u32::from_le_bytes(read_back(&mut emu, errno_ptr, 4).try_into().unwrap());
    assert_eq!(errno, 22, "errno should be EINVAL (22)");

    // Invalid origin (origin = 3)
    let res = call(&mut emu, "fseek", &[stream, 0, 3]);
    assert_ne!(res, 0, "invalid origin should fail");
    let errno = u32::from_le_bytes(read_back(&mut emu, errno_ptr, 4).try_into().unwrap());
    assert_eq!(errno, 22, "errno should be EINVAL (22)");

    assert_eq!(call(&mut emu, "fclose", &[stream]), 0);
}

#[test]
fn ftell_on_invalid_stream_fails_with_ebadf() {
    let mut emu = windows_emulator();
    let res = call(&mut emu, "ftell", &[0xdeadbeef]);
    assert_eq!(res as i64, -1, "ftell on invalid stream must return -1L");
    let errno_ptr = call(&mut emu, "_errno", &[]);
    let errno = u32::from_le_bytes(read_back(&mut emu, errno_ptr, 4).try_into().unwrap());
    assert_eq!(errno, 9, "errno should be EBADF (9)");
}

#[test]
fn feof_and_clearerr_semantics() {
    let mut emu = windows_emulator();
    emu.vfs.seed_path("eof_test.bin", b"abc".to_vec());
    let path = plant(&mut emu, SCRATCH, "eof_test.bin");
    let mode = plant(&mut emu, SCRATCH + 0x100, "rb");

    let stream = call(&mut emu, "fopen", &[path, mode]);
    assert_ne!(stream, 0);

    // Seek to end: feof must remain 0
    assert_eq!(call(&mut emu, "fseek", &[stream, 0, 2]), 0);
    assert_eq!(call(&mut emu, "feof", &[stream]), 0);

    // Read 1 byte at EOF: returns EOF and sets feof
    let ch = call(&mut emu, "fgetc", &[stream]);
    assert_eq!(ch as i64, -1);
    assert_eq!(call(&mut emu, "feof", &[stream]), 1);

    // clearerr clears feof
    call(&mut emu, "clearerr", &[stream]);
    assert_eq!(call(&mut emu, "feof", &[stream]), 0);

    // rewind resets cursor and clears feof
    assert_eq!(call(&mut emu, "fseek", &[stream, 0, 2]), 0);
    assert_eq!(call(&mut emu, "fgetc", &[stream]) as i64, -1);
    assert_eq!(call(&mut emu, "feof", &[stream]), 1);
    call(&mut emu, "rewind", &[stream]);
    assert_eq!(call(&mut emu, "feof", &[stream]), 0);
    assert_eq!(call(&mut emu, "ftell", &[stream]), 0);

    assert_eq!(call(&mut emu, "fclose", &[stream]), 0);
}

/// Zero from `GetSystemDirectoryA` means failure, and the Go runtime stops on
/// it before `main`. A buffer that fits gets the path and its NUL, and the
/// return value leaves the NUL out; one that does not gets nothing, and the
/// return value is the size it needs, NUL included.
#[test]
fn the_system_directory_apis_answer_with_a_path() {
    let mut emu = windows_emulator();
    let system = "C:\\Windows\\System32";

    let buf = SCRATCH + 0x100;
    let n = call(&mut emu, "GetSystemDirectoryA", &[buf, 260]);
    assert_eq!(n, system.len() as u64);
    let mut expected = system.as_bytes().to_vec();
    expected.push(0);
    assert_eq!(read_back(&mut emu, buf, expected.len()), expected);

    let small = SCRATCH + 0x300;
    plant(&mut emu, small, "untouched");
    let n = call(&mut emu, "GetSystemDirectoryA", &[small, 4]);
    assert_eq!(
        n,
        system.len() as u64 + 1,
        "the size it needs, NUL included"
    );
    assert_eq!(read_back(&mut emu, small, 4), b"unto");

    let wide = SCRATCH + 0x400;
    let n = call(&mut emu, "GetWindowsDirectoryW", &[wide, 260]);
    assert_eq!(n, "C:\\Windows".len() as u64);
    let expected: Vec<u8> = "C:\\Windows\0"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    assert_eq!(read_back(&mut emu, wide, expected.len()), expected);
}

/// The environment block and the command line are pointers the guest reads
/// straight away. They used to point at fixed addresses nothing mapped, so the
/// guest's first read of them faulted.
#[test]
fn the_environment_and_command_line_point_at_readable_memory() {
    let mut emu = windows_emulator();

    let block = call(&mut emu, "GetEnvironmentStringsW", &[]);
    let expected: Vec<u8> = "PATH=C:\\Windows\\System32\0\0"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    assert_eq!(read_back(&mut emu, block, expected.len()), expected);

    let line = call(&mut emu, "GetCommandLineA", &[]);
    assert_eq!(read_back(&mut emu, line, 9), b"test.exe\0");

    let wide = call(&mut emu, "GetCommandLineW", &[]);
    let expected: Vec<u8> = "test.exe\0"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    assert_eq!(read_back(&mut emu, wide, expected.len()), expected);
}

/// `KUSER_SHARED_DATA` is read without a call -- the Go runtime takes its
/// clock from `InterruptTime` at `0x7FFE0008` -- so the page has to exist, and
/// its clock has to be the one the time APIs answer from.
#[test]
fn the_shared_user_data_page_carries_the_process_clock() {
    let mut emu = windows_emulator();
    let page = 0x7FFE_0000u64;
    let u32_at = |emu: &mut Emulator, offset: u64| {
        u32::from_le_bytes(read_back(emu, page + offset, 4).try_into().unwrap())
    };
    let ksystem_time = |emu: &mut Emulator, offset: u64| {
        let low = u32_at(emu, offset) as u64;
        let high1 = u32_at(emu, offset + 4);
        let high2 = u32_at(emu, offset + 8);
        assert_eq!(high1, high2, "the two high words agree");
        (u64::from(high1) << 32) | low
    };

    assert_eq!(u32_at(&mut emu, 0x26C), 10, "NtMajorVersion");
    // Time since boot, which is never zero on a running machine; the Go
    // runtime stops on a zero ("nanotime returning zero").
    assert_ne!(ksystem_time(&mut emu, 0x008), 0, "InterruptTime at start");

    let ms = call(&mut emu, "GetTickCount64", &[]);
    assert_eq!(
        ksystem_time(&mut emu, 0x008),
        ms * 10_000,
        "InterruptTime follows the clock GetTickCount64 answered from"
    );
    let mut file_time = [0u8; 8];
    call(&mut emu, "GetSystemTimeAsFileTime", &[SCRATCH]);
    file_time.copy_from_slice(&read_back(&mut emu, SCRATCH, 8));
    assert_eq!(
        ksystem_time(&mut emu, 0x014),
        u64::from_le_bytes(file_time) + 10_000,
        "SystemTime is GetSystemTimeAsFileTime's clock, one tick on"
    );
}

/// Duplicating the current thread's pseudo-handle gives a real one, written
/// where the caller asked; zero means failure, and the Go runtime stops on it
/// ("runtime.minit: duplicatehandle failed") before `main`.
#[test]
fn duplicating_the_current_thread_gives_a_real_handle() {
    let mut emu = windows_emulator();
    let process = call(&mut emu, "GetCurrentProcess", &[]);
    let thread = call(&mut emu, "GetCurrentThread", &[]);
    let out = SCRATCH + 0x500;
    let space = emu.state.ram_space();
    emu.state.write_space(space, out, &[0u8; 8]).expect("clear");

    // DUPLICATE_SAME_ACCESS
    let ok = call(
        &mut emu,
        "DuplicateHandle",
        &[process, thread, process, out, 0, 0, 2],
    );
    assert_eq!(ok, 1);
    let handle = u64::from_le_bytes(read_back(&mut emu, out, 8).try_into().unwrap());
    assert_ne!(handle, 0, "a handle was written");
    assert_ne!(handle, thread, "not the pseudo-handle itself");
}

/// `sscanf` into the given destinations; returns the assignment count.
fn sscanf(emu: &mut Emulator, input: &[u8], format: &str, destinations: &[u64]) -> u64 {
    let space = emu.state.ram_space();
    let text = SCRATCH + 0x1000;
    let mut bytes = input.to_vec();
    bytes.push(0);
    emu.state.write_space(space, text, &bytes).expect("input");
    let fmt = plant(emu, SCRATCH + 0x1400, format);
    let arglist = SCRATCH + 0x1800;
    for (index, destination) in destinations.iter().enumerate() {
        emu.state
            .write_space(
                space,
                arglist + index as u64 * 8,
                &destination.to_le_bytes(),
            )
            .expect("va_list");
    }
    call(
        emu,
        "__stdio_common_vsscanf",
        &[0, text, input.len() as u64, fmt, 0, arglist],
    )
}

/// A length modifier decides how many bytes a conversion stores. `%f` is a
/// `float`: storing the `double` it parsed wrote eight bytes over a
/// four-byte variable and the one after it.
#[test]
fn sscanf_stores_each_conversion_at_its_declared_width() {
    let mut emu = windows_emulator();
    let out = SCRATCH + 0x2000;
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, out, &[0xEE; 0x60])
        .expect("sentinel");
    let (f, lf, hd, lld, hhd) = (out, out + 0x10, out + 0x20, out + 0x30, out + 0x40);
    let assigned = sscanf(
        &mut emu,
        b"1.5 2.25 -3 5000000000 7",
        "%f %lf %hd %lld %hhd",
        &[f, lf, hd, lld, hhd],
    );
    assert_eq!(assigned, 5);
    let at = |emu: &mut Emulator, a: u64, n: usize| read_back(emu, a, n);
    assert_eq!(at(&mut emu, f, 4), 1.5f32.to_le_bytes(), "%f is a float");
    assert_eq!(at(&mut emu, f + 4, 4), [0xEE; 4], "and nothing past it");
    assert_eq!(
        at(&mut emu, lf, 8),
        2.25f64.to_le_bytes(),
        "%lf is a double"
    );
    assert_eq!(at(&mut emu, hd, 2), (-3i16).to_le_bytes(), "%hd is a short");
    assert_eq!(at(&mut emu, hd + 2, 2), [0xEE; 2]);
    assert_eq!(at(&mut emu, lld, 8), 5_000_000_000i64.to_le_bytes(), "%lld");
    assert_eq!(at(&mut emu, hhd, 2), [7, 0xEE], "%hhd is one byte");
}

/// A sign with no digits after it is a matching failure, not a zero.
#[test]
fn sscanf_does_not_convert_a_bare_sign() {
    let mut emu = windows_emulator();
    let out = SCRATCH + 0x2000;
    assert_eq!(sscanf(&mut emu, b"-x", "%d", &[out]), 0);
    assert_eq!(sscanf(&mut emu, b". 1", "%f", &[out]), 0);
}

/// `%f` takes a hexadecimal number, which this does not convert. Saying so
/// beats the zero that is left when the scan stops at the `x`.
#[test]
fn sscanf_does_not_convert_the_zero_of_a_hexadecimal_float() {
    let mut emu = windows_emulator();
    let out = SCRATCH + 0x2000;
    write(&mut emu, out, &1.5f32.to_le_bytes());
    assert_eq!(sscanf(&mut emu, b"0x1F", "%f", &[out]), 0);
    assert_eq!(sscanf(&mut emu, b"-0X1.8p1", "%f", &[out]), 0);
    assert_eq!(read_back(&mut emu, out, 4), 1.5f32.to_le_bytes());
    assert_eq!(sscanf(&mut emu, b"0 1", "%f", &[out]), 1);
    assert_eq!(read_back(&mut emu, out, 4), 0f32.to_le_bytes());
}

/// Input that ends before the first field is `EOF`, not a count of zero, and
/// `_snscanf` ends it early.
#[test]
fn sscanf_stops_at_the_end_of_its_input() {
    let mut emu = windows_emulator();
    let out = SCRATCH + 0x2000;
    assert_eq!(sscanf(&mut emu, b"", "%d", &[out]) as i32, EOF);
    assert_eq!(sscanf(&mut emu, b"  ", "%s", &[out]) as i32, EOF);
    assert_eq!(sscanf(&mut emu, b"5", "%d %d", &[out, out]), 1);

    let input = plant(&mut emu, SCRATCH + 0x1000, "1234");
    let format = plant(&mut emu, SCRATCH + 0x1400, "%d");
    write(&mut emu, SCRATCH + 0x1800, &out.to_le_bytes());
    let args = [0, input, 2, format, 0, SCRATCH + 0x1800];
    assert_eq!(call(&mut emu, "__stdio_common_vsscanf", &args), 1);
    assert_eq!(int_at(&mut emu, out), 12);
}

/// `%c` takes bytes, and the input need not be split on a character
/// boundary: slicing the decoded text at a byte offset inside `é` panicked.
#[test]
fn sscanf_c_takes_bytes_even_inside_a_multibyte_character() {
    let mut emu = windows_emulator();
    let out = SCRATCH + 0x2000;
    let assigned = sscanf(&mut emu, "é!".as_bytes(), "%c", &[out]);
    assert_eq!(assigned, 1);
    assert_eq!(read_back(&mut emu, out, 1), [0xC3]);
}

/// An allocation no heap can satisfy is NULL, as it is on Windows -- not an
/// overflow, and not a host allocation of the requested size.
#[test]
fn an_impossible_allocation_is_null() {
    let mut emu = windows_emulator();
    assert_eq!(call(&mut emu, "malloc", &[u64::MAX]), 0);
    assert_eq!(call(&mut emu, "calloc", &[1 << 40, 1 << 30]), 0);
    let ok = call(&mut emu, "calloc", &[0x10, 0x10]);
    assert_ne!(ok, 0);
    assert_eq!(read_back(&mut emu, ok, 0x100), vec![0u8; 0x100]);
}

// ── Win32 file handles ──────────────────────────────────────────────────────

const GENERIC_READ: u64 = 0x8000_0000;
const GENERIC_WRITE: u64 = 0x4000_0000;
const CREATE_NEW: u64 = 1;
const CREATE_ALWAYS: u64 = 2;
const OPEN_EXISTING: u64 = 3;
const FILE_BEGIN: u64 = 0;
const FILE_END: u64 = 2;
/// `GetStdHandle`'s argument for standard input, `(DWORD)-10`.
const STD_INPUT: u64 = 0xFFFF_FFF6;

fn create_file(emu: &mut Emulator, name: u64, access: u64, disposition: u64) -> u64 {
    call(emu, "CreateFileA", &[name, access, 0, 0, disposition, 0, 0])
}

/// `ReadFile` into `SCRATCH + 0x1000`; answers what it returned and the
/// bytes it says it read.
fn read_file(emu: &mut Emulator, handle: u64, count: u64) -> (u64, Vec<u8>) {
    let buffer = SCRATCH + 0x1000;
    let read = SCRATCH + 0x1800;
    let ok = call(emu, "ReadFile", &[handle, buffer, count, read, 0]);
    let n = u32::from_le_bytes(read_back(emu, read, 4).try_into().expect("u32"));
    (ok, read_back(emu, buffer, n as usize))
}

/// A path the VFS holds opens as that file: `ReadFile` on the handle reads
/// the file's bytes, not standard input, and moves through it.
#[test]
fn create_file_reads_the_file_the_path_names_and_not_stdin() {
    let mut emu = windows_emulator();
    emu.seed_stdin(b"from stdin");
    emu.vfs.path_seeds.insert(
        "input.bin".into(),
        std::sync::Arc::new(b"file bytes".to_vec()),
    );
    let name = plant(&mut emu, SCRATCH, "input.bin");

    let handle = create_file(&mut emu, name, GENERIC_READ, OPEN_EXISTING);
    assert_ne!(handle, u64::MAX, "error {}", emu.win_last_error);
    assert_eq!(read_file(&mut emu, handle, 4), (1, b"file".to_vec()));
    assert_eq!(read_file(&mut emu, handle, 64), (1, b" bytes".to_vec()));
    // End of file: success, nothing read.
    assert_eq!(read_file(&mut emu, handle, 64), (1, Vec::new()));

    assert_eq!(call(&mut emu, "GetFileSize", &[handle, 0]), 10);
    let size = SCRATCH + 0x1900;
    assert_eq!(call(&mut emu, "GetFileSizeEx", &[handle, size]), 1);
    assert_eq!(read_back(&mut emu, size, 8), 10u64.to_le_bytes());

    // Back four bytes from the end, then read what is there.
    let back = (-4i32) as u32 as u64;
    assert_eq!(
        call(&mut emu, "SetFilePointer", &[handle, back, 0, FILE_END]),
        6
    );
    assert_eq!(read_file(&mut emu, handle, 64), (1, b"ytes".to_vec()));
    let position = SCRATCH + 0x1a00;
    assert_eq!(
        call(
            &mut emu,
            "SetFilePointerEx",
            &[handle, 5, position, FILE_BEGIN]
        ),
        1
    );
    assert_eq!(read_back(&mut emu, position, 8), 5u64.to_le_bytes());
    assert_eq!(read_file(&mut emu, handle, 64), (1, b"bytes".to_vec()));

    // Standard input is still standard input.
    let stdin = call(&mut emu, "GetStdHandle", &[STD_INPUT]);
    assert_eq!(read_file(&mut emu, stdin, 64), (1, b"from stdin".to_vec()));

    // Closed, the handle names nothing.
    assert_eq!(call(&mut emu, "CloseHandle", &[handle]), 1);
    assert_eq!(read_file(&mut emu, handle, 4).0, 0);
    assert_eq!(emu.win_last_error, 6, "ERROR_INVALID_HANDLE");
}

/// A path nobody seeded does not exist: opening it for reading fails with
/// `ERROR_FILE_NOT_FOUND` rather than reading as an empty file, and the
/// failure is the invalid handle, not a handle that reads stdin.
#[test]
fn create_file_on_a_missing_path_fails_with_file_not_found() {
    let mut emu = windows_emulator();
    emu.seed_stdin(b"from stdin");
    let name = plant(&mut emu, SCRATCH, "missing.bin");
    assert_eq!(
        create_file(&mut emu, name, GENERIC_READ, OPEN_EXISTING),
        u64::MAX
    );
    assert_eq!(emu.win_last_error, 2, "ERROR_FILE_NOT_FOUND");
    assert_eq!(read_file(&mut emu, u64::MAX, 4).0, 0);
    assert_eq!(emu.win_last_error, 6, "ERROR_INVALID_HANDLE");

    // The wide entry point takes the same path through the VFS.
    let wide: Vec<u8> = "missing.bin\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, SCRATCH + 0x100, &wide)
        .expect("plant");
    let handle = call(
        &mut emu,
        "CreateFileW",
        &[SCRATCH + 0x100, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0],
    );
    assert_eq!(handle, u64::MAX);
    assert_eq!(emu.win_last_error, 2);
}

/// A file created for writing takes the bytes written to it and gives them
/// back; one opened for reading only refuses writes; `CREATE_NEW` refuses a
/// path that exists; `CREATE_ALWAYS` empties one.
#[test]
fn create_file_writes_read_back_and_dispositions_are_honoured() {
    let mut emu = windows_emulator();
    let name = plant(&mut emu, SCRATCH, "out.bin");
    let handle = create_file(&mut emu, name, GENERIC_READ | GENERIC_WRITE, CREATE_NEW);
    assert_ne!(handle, u64::MAX, "error {}", emu.win_last_error);
    let data = plant(&mut emu, SCRATCH + 0x200, "written");
    let written = SCRATCH + 0x1900;
    assert_eq!(
        call(&mut emu, "WriteFile", &[handle, data, 7, written, 0]),
        1
    );
    assert_eq!(read_back(&mut emu, written, 4), 7u32.to_le_bytes());
    assert_eq!(
        call(&mut emu, "SetFilePointer", &[handle, 0, 0, FILE_BEGIN]),
        0
    );
    assert_eq!(read_file(&mut emu, handle, 64), (1, b"written".to_vec()));

    emu.vfs
        .path_seeds
        .insert("seeded.bin".into(), std::sync::Arc::new(b"old".to_vec()));
    let seeded = plant(&mut emu, SCRATCH + 0x300, "seeded.bin");
    assert_eq!(
        create_file(&mut emu, seeded, GENERIC_WRITE, CREATE_NEW),
        u64::MAX
    );
    assert_eq!(emu.win_last_error, 80, "ERROR_FILE_EXISTS");

    let read_only = create_file(&mut emu, seeded, GENERIC_READ, OPEN_EXISTING);
    assert_eq!(
        call(&mut emu, "WriteFile", &[read_only, data, 7, written, 0]),
        0
    );
    assert_eq!(emu.win_last_error, 5, "ERROR_ACCESS_DENIED");

    let truncated = create_file(&mut emu, seeded, GENERIC_READ, CREATE_ALWAYS);
    assert_eq!(emu.win_last_error, 183, "ERROR_ALREADY_EXISTS");
    assert_eq!(call(&mut emu, "GetFileSize", &[truncated, 0]), 0);
}

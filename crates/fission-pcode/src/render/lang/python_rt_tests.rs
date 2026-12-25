//! The `fission_rt` runtime module against fixed C / p-code semantics.
//!
//! Each test writes the embedded module to a fresh directory and runs one
//! assertion script through CPython (an external test input). Only the
//! shipped runtime runs here; printed code is never executed (ADR 0021).

use super::python_check::run_python;
use super::{PYTHON_RUNTIME_API, python_runtime_module};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

fn runtime_dir() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fission-rt-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create runtime dir");
    std::fs::write(dir.join("fission_rt.py"), python_runtime_module()).expect("write runtime");
    dir
}

/// Run `body` after `from fission_rt import *`; it must print exactly `ok`.
fn check(body: &str) {
    let dir = runtime_dir();
    let script = format!("from fission_rt import *\n{body}\nprint(\"ok\")\n");
    let result = run_python(&script, &dir);
    let _ = std::fs::remove_dir_all(&dir);
    match result {
        None => {}
        // CPython writes CRLF on Windows.
        Some(Ok(stdout)) => assert_eq!(stdout.replace("\r\n", "\n"), "ok\n", "{body}"),
        Some(Err(stderr)) => panic!("runtime check failed:\n{stderr}\nscript:\n{body}"),
    }
}

#[test]
fn the_runtime_file_names_its_api_on_line_one() {
    assert_eq!(
        python_runtime_module().lines().next(),
        Some(format!("# fission_rt api {PYTHON_RUNTIME_API}").as_str())
    );
}

#[test]
fn python_rt_reports_its_api() {
    check("assert API == 1");
}

#[test]
fn python_rt_integer_wrapping_matches_twos_complement() {
    check(
        "assert u8(256) == 0 and u8(-1) == 255 and s8(128) == -128 and s32(0xffffffff) == -1\n\
         assert u64(-1) == 0xffffffffffffffff and s64(1 << 63) == -(1 << 63)\n\
         assert u16(0x12345) == 0x2345 and s16(0x8000) == -32768 and u128(-1) == (1 << 128) - 1",
    );
}

#[test]
fn python_rt_signed_division_truncates_toward_zero() {
    check(
        "assert sdiv(-7, 2) == -3 and smod(-7, 2) == -1 and sdiv(7, -2) == -3 and smod(7, -2) == 1\n\
         try:\n    sdiv(1, 0)\n    raise AssertionError('division by zero must raise')\n\
         except ZeroDivisionError:\n    pass",
    );
}

#[test]
fn python_rt_shifts_follow_p_code_at_and_past_the_width() {
    check(
        "assert shl(1, 31, 32) == 0x80000000 and shl(1, 32, 32) == 0 and shl(1, 40, 32) == 0\n\
         assert shr(0x80000000, 31, 32) == 1 and shr(0x80000000, 32, 32) == 0\n\
         assert sar(s32(0x80000000), 31, 32) == -1 and sar(s32(0x80000000), 40, 32) == -1 and sar(5, 40, 32) == 0\n\
         assert shl(1, -1, 32) == 0 and shr(8, -1, 32) == 0 and sar(-8, -1, 32) == -1",
    );
}

#[test]
fn python_rt_floats_round_and_return_ieee_results() {
    check(
        "import math\n\
         assert f32(0.1) != 0.1 and f32(0.1) == f32(f32(0.1)) and f32(1e39) == math.inf and f32(-1e39) == -math.inf\n\
         assert math.isnan(f32(math.nan)) and f64(1) == 1.0 and f80(1.5) == 1.5\n\
         assert fdiv(1.0, 0.0) == math.inf and fdiv(-1.0, 0.0) == -math.inf and fdiv(1.0, -0.0) == -math.inf\n\
         assert math.isnan(fdiv(0.0, 0.0)) and fdiv(6.0, 3.0) == 2.0\n\
         assert fmod(-7.0, 2.0) == -1.0 and math.isnan(fmod(1.0, 0.0)) and math.isnan(fmod(math.inf, 2.0))",
    );
}

#[test]
fn python_rt_float_to_int_saturates_like_the_emulator_default() {
    check(
        "import math\n\
         assert ftoi(-2.9, 32, True) == -2 and ftoi(math.nan, 32, True) == 0\n\
         assert ftoi(1e300, 64, True) == (1 << 63) - 1 and ftoi(-1e300, 64, True) == -(1 << 63)\n\
         assert ftoi(3e9, 32, False) == 3000000000 and ftoi(math.inf, 32, True) == -1",
    );
}

#[test]
fn python_rt_bit_reinterpretation_round_trips() {
    check(
        "assert f32_bits(1.0) == 0x3f800000 and f32_from_bits(0x3f800000) == 1.0\n\
         assert f64_bits(1.0) == 0x3ff0000000000000 and f64_from_bits(0x3ff0000000000000) == 1.0",
    );
}

#[test]
fn python_rt_memory_is_sparse_typed_and_byte_ordered() {
    check(
        "mem.configure(ptr_bits=64, big_endian=False)\n\
         mem.map(0x140000000, bytes([1, 2, 3, 4, 0xff, 0xff, 0xff, 0xff]))\n\
         assert mem.u32[0x140000000] == 0x04030201 and mem.s32[0x140000004] == -1 and mem.u8[0x140000004] == 255\n\
         mem.u16[0x7fff0000] = 0x1234\n\
         assert mem.read(0x7fff0000, 2) == b'\\x34\\x12'\n\
         mem.u32[0x7fff0ffe] = 0xaabbccdd\n\
         assert mem.u32[0x7fff0ffe] == 0xaabbccdd\n\
         mem.write(0x7fff0200, b'xy')\n\
         assert mem.read(0x7fff0200, 2) == b'xy'\n\
         mem.f64[0x7fff0300] = 2.5\n\
         assert mem.f64[0x7fff0300] == 2.5\n\
         mem.f32[0x7fff0310] = 0.1\n\
         assert mem.f32[0x7fff0310] == f32(0.1)\n\
         mem.bool[0x7fff0320] = True\n\
         mem.u8[0x7fff0321] = 2\n\
         assert mem.bool[0x7fff0320] is True and mem.bool[0x7fff0321] is True and mem.u8[0x7fff0320] == 1\n\
         mem.ptr[0x7fff0330] = 0x140000000\n\
         assert mem.ptr[0x7fff0330] == 0x140000000 and mem.u64[0x7fff0330] == 0x140000000\n\
         try:\n    mem.u8[0x10]\n    raise AssertionError('unmapped read must raise')\n\
         except Unmapped:\n    pass\n\
         mem.configure(ptr_bits=32, big_endian=True)\n\
         mem.u32[0x1000] = 0x01020304\n\
         assert mem.read(0x1000, 4) == b'\\x01\\x02\\x03\\x04' and mem.u32[0x100001000] == 0x01020304\n\
         assert ptr(0x100001000) == 0x1000",
    );
}

#[test]
fn python_rt_x87_values_take_ten_bytes() {
    check(
        "mem.configure(ptr_bits=64, big_endian=False)\n\
         mem.f80[0x7fff0100] = 1.5\n\
         assert mem.read(0x7fff0100, 10) == (0xc000000000000000).to_bytes(8, 'little') + (0x3fff).to_bytes(2, 'little')\n\
         assert mem.f80[0x7fff0100] == 1.5\n\
         mem.f80[0x7fff0110] = -0.0\n\
         mem.f80[0x7fff0120] = 0.0\n\
         assert mem.f80[0x7fff0120] == 0.0\n\
         mem.f80[0x7fff0130] = 3.0e-310\n\
         assert mem.f80[0x7fff0130] == 3.0e-310",
    );
}

#[test]
fn python_rt_frames_symbols_and_strings_live_in_memory() {
    check(
        "a = frame.slot(8); b = frame.slot(8)\n\
         assert a % 16 == 0 and b % 16 == 0 and b != a and mem.u64[a] == 0\n\
         define('G', 0x2000)\n\
         assert addr('G') == 0x2000\n\
         try:\n    addr('missing')\n    raise AssertionError('undefined symbol must raise')\n\
         except KeyError as error:\n    assert 'missing' in str(error)\n\
         s = cstr(b'hi\\x00')\n\
         assert mem.read(s, 3) == b'hi\\x00' and cstr(b'hi\\x00') == s and cstr(b'ho\\x00') != s",
    );
}

#[test]
fn python_rt_indirect_calls_resolve_registered_and_defined_callables() {
    check(
        "register(0x3000, lambda x: x + 1)\n\
         assert icall(0x3000, 41) == 42\n\
         def callee(x):\n    return x * 2\n\
         define('callee', 0x4000)\n\
         assert icall(0x4000, 21) == 42\n\
         try:\n    icall(0x5000)\n    raise AssertionError('unmapped call must raise')\n\
         except Unmapped:\n    pass\n\
         assert va_start((1, 2)) == [1, 2]",
    );
}

#[test]
fn python_rt_f32_rounds_a_wide_integer_once() {
    // 2**60 + 2**36 + 1 is above half an f32 ulp (2**36) past 2**60, so C's
    // single rounding goes up; rounding through a double first ties down.
    check(
        "assert int(f32(2**60 + 2**36 + 1)) == 2**60 + 2**37\n\
         assert int(f32(-(2**60 + 2**36 + 1))) == -(2**60 + 2**37)\n\
         assert f32(2**60 + 2**36) == 2**60 and f32(2**60 + 3 * 2**36) == 2**60 + 2**38\n\
         assert f32(1 << 200) == float('inf') and f32(-(1 << 2000)) == -float('inf')",
    );
}

#[test]
fn python_rt_reconfiguring_forgets_string_literals() {
    check(
        "a = cstr(b'a\\x00')\n\
         mem.configure(ptr_bits=64, big_endian=False)\n\
         b = cstr(b'b\\x00')\n\
         a2 = cstr(b'a\\x00')\n\
         assert mem.read(a2, 2) == b'a\\x00' and mem.read(b, 2) == b'b\\x00'",
    );
}

#[test]
fn python_rt_allocators_never_overwrite_memory_the_caller_mapped() {
    check(
        "mem.configure(ptr_bits=32, big_endian=False)\n\
         mem.map(0xBFEFFFF0, b'\\x11' * 16)\n\
         try:\n    frame.slot(16)\nexcept MemoryError:\n    pass\nelse:\n    raise AssertionError('slot over a mapped page')\n\
         assert mem.read(0xBFEFFFF0, 16) == b'\\x11' * 16",
    );
}

#[test]
fn python_rt_frame_slots_and_strings_never_meet() {
    check(
        "mem.configure(ptr_bits=32, big_endian=False)\n\
         cstr(b'x\\x00')\n\
         try:\n    frame.slot(16 << 20)\nexcept MemoryError:\n    pass\nelse:\n    raise AssertionError('frame grew into the strings')\n\
         frame.reset()\n\
         assert frame.slot(16) == 0xBFF00000 - 16",
    );
}

#[test]
fn python_rt_carry_scarry_and_sborrow_match_pcode_overflow_semantics() {
    check(
        "assert carry(0xffffffff, 1, 32) is True\n\
         assert carry(0xfffffffe, 1, 32) is False\n\
         assert carry(0xff, 1, 8) is True\n\
         assert scarry(0x7fffffff, 1, 32) is True\n\
         assert scarry(0x7ffffffe, 1, 32) is False\n\
         assert scarry(-0x80000000, -1, 32) is True\n\
         assert scarry(127, 1, 8) is True\n\
         assert sborrow(-0x80000000, 1, 32) is True\n\
         assert sborrow(0x7fffffff, -1, 32) is True\n\
         assert sborrow(5, 10, 32) is False\n\
         assert sborrow(-128, 1, 8) is True",
    );
}

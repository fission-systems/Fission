//! T8 against a model written directly in Rust from the instruction list in
//! `specs/t8.fsl`'s comments and the M0 document, not from the spec's code.
//! Every instruction runs on every 16-bit value of `R` (A and X), with the
//! flags set and clear: by the evaluator after decoding, and by the
//! projection.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    a: u8,
    x: u8,
    z: bool,
    c: bool,
    n: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ModelOutcome {
    Done(State),
    Fault(&'static str),
}

fn flags(mut s: State, value: u8) -> State {
    s.z = value == 0;
    s.n = value & 0x80 != 0;
    s
}

/// The model: one function per opcode, from the ISA's description.
fn model(bytes: &[u8], s: State) -> Option<ModelOutcome> {
    use ModelOutcome::*;
    let imm = |i: usize| bytes.get(i).copied();
    Some(match bytes[0] {
        0x01 => {
            let v = imm(1)?;
            Done(flags(State { a: v, ..s }, v))
        }
        0x02 => {
            let v = imm(1)?;
            Done(flags(State { x: v, ..s }, v))
        }
        0x10 | 0x11 | 0x12 => {
            let (dst, src) = match bytes[0] {
                0x10 => (s.a, s.x),
                0x11 => (s.a, imm(1)?),
                _ => (s.x, s.a),
            };
            let (r, carry) = dst.overflowing_add(src);
            let mut t = flags(s, r);
            t.c = carry;
            if bytes[0] == 0x12 {
                t.x = r;
            } else {
                t.a = r;
            }
            Done(t)
        }
        0x13 | 0x14 => {
            let rv = u16::from(s.a) | (u16::from(s.x) << 8);
            let src = if bytes[0] == 0x13 {
                rv
            } else {
                u16::from(imm(1)?) | (u16::from(imm(2)?) << 8)
            };
            let (r, carry) = rv.overflowing_add(src);
            Done(State {
                a: r as u8,
                x: (r >> 8) as u8,
                z: r == 0,
                c: carry,
                n: r & 0x8000 != 0,
            })
        }
        0x20 => {
            let r = s.a.wrapping_sub(s.x);
            let mut t = flags(State { a: r, ..s }, r);
            t.c = s.a < s.x;
            Done(t)
        }
        0x30 => {
            let r = s.a & s.x;
            Done(flags(State { a: r, ..s }, r))
        }
        0x31 => {
            let r = s.a ^ s.x;
            Done(flags(State { a: r, ..s }, r))
        }
        0x32 => Done(flags(State { a: 0, ..s }, 0)),
        0x40 => {
            let r = s.a << 1;
            let mut t = flags(State { a: r, ..s }, r);
            t.c = s.a & 0x80 != 0;
            Done(t)
        }
        0x50 => {
            let p = u16::from(s.a) * u16::from(s.x);
            Done(State {
                a: p as u8,
                x: (p >> 8) as u8,
                z: p == 0,
                ..s
            })
        }
        0x60 => Done(State {
            a: s.x,
            x: s.a,
            ..s
        }),
        0x70 => {
            if (s.a as i8).checked_add(s.x as i8).is_none() {
                return Some(Fault("overflow"));
            }
            let r = s.a.wrapping_add(s.x);
            Done(flags(State { a: r, ..s }, r))
        }
        0xff => Fault("break"),
        _ => return None,
    })
}

fn machine_of(isa: &Isa, s: State) -> Machine {
    let mut m = Machine::new(isa);
    let reg = |name: &str| match isa.storage(name) {
        Some(Storage::Register(i)) => i,
        _ => panic!("{name} is a register"),
    };
    m.registers[reg("R")] = u64::from(s.a) | (u64::from(s.x) << 8);
    m.registers[reg("Z")] = u64::from(s.z);
    m.registers[reg("C")] = u64::from(s.c);
    m.registers[reg("N")] = u64::from(s.n);
    m
}

fn state_of(isa: &Isa, registers: &[u64]) -> State {
    let reg = |name: &str| match isa.storage(name) {
        Some(Storage::Register(i)) => registers[i],
        _ => panic!("{name} is a register"),
    };
    State {
        a: reg("R") as u8,
        x: (reg("R") >> 8) as u8,
        z: reg("Z") != 0,
        c: reg("C") != 0,
        n: reg("N") != 0,
    }
}

const OPCODES: [&[u8]; 16] = [
    &[0x01, 0x80],
    &[0x02, 0x00],
    &[0x10],
    &[0x11, 0xff],
    &[0x12],
    &[0x13],
    &[0x14, 0x01, 0x80],
    &[0x20],
    &[0x30],
    &[0x31],
    &[0x32],
    &[0x40],
    &[0x50],
    &[0x60],
    &[0x70],
    &[0xff],
];

#[test]
fn every_instruction_on_every_state_agrees_with_the_model() {
    let isa = isa(T8);
    let mut checked = 0u64;
    let mut faults = 0u64;
    for bytes in OPCODES {
        let decoded = eval::decode(&isa, bytes).expect("defined");
        assert_eq!(decoded.length, bytes.len());
        for r in 0..=u16::MAX {
            for flag_bits in [0u8, 0b111, 0b101] {
                let s = State {
                    a: r as u8,
                    x: (r >> 8) as u8,
                    z: flag_bits & 1 != 0,
                    c: flag_bits & 2 != 0,
                    n: flag_bits & 4 != 0,
                };
                let expected = model(bytes, s).expect("model covers the opcode");
                let machine = machine_of(&isa, s);
                let (after, outcome) =
                    run_eval(&isa, decoded.op, decoded.width, &decoded.bindings, &machine);
                let (projected, projected_outcome) =
                    run_projection(&isa, decoded.op, decoded.width, &decoded.bindings, &machine)
                        .expect("T8 projects");
                match &expected {
                    ModelOutcome::Done(t) => {
                        assert_eq!(outcome, Outcome::Completed, "{bytes:02x?} {s:?}");
                        assert_eq!(
                            state_of(&isa, &after.registers),
                            *t,
                            "eval {bytes:02x?} {s:?}"
                        );
                        assert_eq!(projected_outcome, Outcome::Completed);
                        assert_eq!(state_of(&isa, &projected), *t, "pcode {bytes:02x?} {s:?}");
                    }
                    ModelOutcome::Fault(name) => {
                        faults += 1;
                        assert_eq!(outcome, Outcome::Fault(name.to_string()));
                        assert_eq!(projected_outcome, Outcome::Fault(name.to_string()));
                        // Faults come before any write in T8.
                        assert_eq!(state_of(&isa, &after.registers), s);
                        assert_eq!(state_of(&isa, &projected), s);
                    }
                }
                checked += 1;
            }
        }
    }
    eprintln!("T8: {} instructions x 65536 states x 3 flag settings = {checked} runs, {faults} faults, evaluator and projection equal to the model", OPCODES.len());
}

#[test]
fn undefined_and_truncated_encodings_are_reported() {
    let isa = isa(T8);
    let defined: Vec<u8> = OPCODES.iter().map(|b| b[0]).collect();
    let mut undefined = 0;
    for byte in 0..=u8::MAX {
        let result = eval::decode(&isa, &[byte, 0, 0]);
        if defined.contains(&byte) {
            assert!(result.is_ok(), "{byte:#04x}");
        } else {
            assert_eq!(result, Err(eval::DecodeError::Undefined), "{byte:#04x}");
            undefined += 1;
        }
        if model(
            &[byte],
            State {
                a: 0,
                x: 0,
                z: false,
                c: false,
                n: false,
            },
        )
        .is_none()
            && defined.contains(&byte)
        {
            // An opcode that needs an immediate: missing it is truncation.
            assert_eq!(
                eval::decode(&isa, &[byte]),
                Err(eval::DecodeError::Truncated)
            );
        }
    }
    assert_eq!(eval::decode(&isa, &[]), Err(eval::DecodeError::Truncated));
    assert_eq!(
        eval::decode(&isa, &[0x14, 0x01]),
        Err(eval::DecodeError::Truncated)
    );
    assert_eq!(undefined, 256 - OPCODES.len());
}

#[test]
fn update_order_is_observable() {
    // SHL reads `dst` after writing it; reading it before gives other flags.
    let isa = isa(T8);
    let reordered = T8.replace(
        "  C := dst[W-1:W-1];\n  dst := dst << 1;\n  Z := dst == 0;\n  N := dst[W-1:W-1];",
        "  C := dst[W-1:W-1];\n  Z := dst == 0;\n  N := dst[W-1:W-1];\n  dst := dst << 1;",
    );
    assert_ne!(reordered, T8);
    let other = super::isa(&reordered);
    let decoded = eval::decode(&isa, &[0x40]).unwrap();
    let mut differ = 0;
    for a in 0..=u8::MAX {
        let s = State {
            a,
            x: 0,
            z: false,
            c: false,
            n: false,
        };
        let (x, _) = run_eval(
            &isa,
            decoded.op,
            decoded.width,
            &decoded.bindings,
            &machine_of(&isa, s),
        );
        let (y, _) = run_eval(
            &other,
            decoded.op,
            decoded.width,
            &decoded.bindings,
            &machine_of(&other, s),
        );
        differ += u32::from(x.registers != y.registers);
    }
    eprintln!("update order: moving the flag writes before the shift changes the result for {differ} of 256 inputs");
    assert!(differ > 100, "{differ}");
}

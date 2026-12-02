//! Every operator at every width, on immediates: the evaluator and the
//! projection against formulas written here in plain Rust. The two specs
//! under test use only some operators (no `sext`, no `>>s`, no 1-bit
//! arithmetic); this covers the rest.

use super::*;

const OPS: &str = "isa ops endian little;
register O: bits<64> @ 0x0;
register S8: bits<8> @ 0x10;
register B0: bits<1> @ 0x20;
register B1: bits<1> @ 0x21;
register B2: bits<1> @ 0x22;
register B3: bits<1> @ 0x23;
register B4: bits<1> @ 0x24;
register B5: bits<1> @ 0x25;
register B6: bits<1> @ 0x26;
op SEXT<W: 8|16|32>(x: in bits<W>) { O := sext<64>(x); }
op ASHR<W: 8|16|32|64>(x: in bits<W>, y: in bits<W>) { O := zext<64>(x >>s y); }
op LSHR<W: 8|16|32|64>(x: in bits<W>, y: in bits<W>) { O := zext<64>(x >> y); }
op SHL<W: 8|16|32|64>(x: in bits<W>, y: in bits<W>) { O := zext<64>(x << y); }
op LTS<W: 8|16|32|64>(x: in bits<W>, y: in bits<W>) { B0 := x <s y; B1 := x <=s y; B2 := x <u y; B3 := x <=u y; }
op MID<W: 16|32|64>(x: in bits<W>) { O := zext<64>(x[11:4]); B0 := x[W-1:W-1]; B1 := x[5:5]; }
op BITS(p: in bits<8>, q: in bits<8>) {
  let a = p[0:0];
  let b = q[3:3];
  B0 := a + b;
  B1 := a - b;
  B2 := a * b;
  B3 := ~a;
  B4 := -a;
  B5 := a == b;
  B6 := a <u b;
  S8 := sext<8>(b);
  O := zext<64>(zext<8>(a) ++ zext<8>(b));
}
";

fn sext(value: u64, width: u32) -> i128 {
    let v = i128::from(value);
    if width < 128 && v >= 1i128 << (width - 1) {
        v - (1i128 << width)
    } else {
        v
    }
}

fn masked(value: i128, width: u32) -> u64 {
    value.rem_euclid(1i128 << width) as u64
}

/// The expected registers after each op, from the M0 definitions.
fn expected(op: &str, width: Option<u32>, x: u64, y: u64) -> Vec<(&'static str, u64)> {
    let w = width.unwrap_or(8);
    match op {
        "SEXT" => vec![("O", masked(sext(x, w), 64))],
        "ASHR" => {
            let shift = y.min(127) as u32;
            vec![("O", masked(sext(x, w) >> shift, w))]
        }
        "LSHR" => vec![("O", if y >= u64::from(w) { 0 } else { x >> y })],
        "SHL" => vec![(
            "O",
            if y >= u64::from(w) {
                0
            } else {
                masked(i128::from(x) << y, w)
            },
        )],
        "LTS" => vec![
            ("B0", u64::from(sext(x, w) < sext(y, w))),
            ("B1", u64::from(sext(x, w) <= sext(y, w))),
            ("B2", u64::from(x < y)),
            ("B3", u64::from(x <= y)),
        ],
        "MID" => vec![
            ("O", (x >> 4) & 0xff),
            ("B0", (x >> (w - 1)) & 1),
            ("B1", (x >> 5) & 1),
        ],
        "BITS" => {
            let (a, b) = (x & 1, (y >> 3) & 1);
            vec![
                ("B0", (a + b) % 2),
                ("B1", (a + 2 - b) % 2),
                ("B2", a * b),
                ("B3", 1 - a),
                ("B4", a),
                ("B5", u64::from(a == b)),
                ("B6", u64::from(a < b)),
                ("S8", if b == 1 { 0xff } else { 0 }),
                ("O", (a << 8) | b),
            ]
        }
        other => unreachable!("{other}"),
    }
}

#[test]
fn every_operator_agrees_with_its_definition() {
    let isa = isa(OPS);
    let mut rng = Rng(0x0b5);
    let mut runs = 0u64;
    for op in &isa.ops {
        let index = isa.op(&op.name).expect("declared");
        for (&width, instance) in &op.instances {
            let w = width.unwrap_or(8);
            let m = eval::mask(w);
            for k in 0..3000u64 {
                let x = match k % 4 {
                    0 => rng.next() & m,
                    1 => (1u64 << (w - 1)) | (rng.next() & (m >> 1)),
                    2 => k & m,
                    _ => m - (k & 0xf).min(m),
                };
                let y = match k % 3 {
                    0 => k % (u64::from(w) + 4),
                    1 => rng.next() & m,
                    _ => x,
                } & m;
                let args = [x, y];
                let bindings: Vec<Binding> = instance
                    .operands
                    .iter()
                    .enumerate()
                    .map(|(i, _)| Binding::Immediate(args[i]))
                    .collect();
                let mut machine = Machine::new(&isa);
                for r in machine.registers.iter_mut() {
                    *r = rng.next();
                }
                for (i, register) in isa.registers.iter().enumerate() {
                    machine.registers[i] &= eval::mask(register.width);
                }
                let (evaluated, _) = run_eval(&isa, index, width, &bindings, &machine);
                let (projected, _) = run_projection(&isa, index, width, &bindings, &machine)
                    .unwrap_or_else(|e| panic!("{}{width:?}: {e}", op.name));
                for (name, value) in expected(&op.name, width, x, y) {
                    let Some(Storage::Register(r)) = isa.storage(name) else {
                        panic!("{name} is a register")
                    };
                    assert_eq!(
                        evaluated.registers[r], value,
                        "eval {}{width:?} {name} x={x:#x} y={y:#x}",
                        op.name
                    );
                    assert_eq!(
                        projected[r], value,
                        "pcode {}{width:?} {name} x={x:#x} y={y:#x}",
                        op.name
                    );
                }
                runs += 1;
            }
        }
    }
    eprintln!("operators: {runs} runs over {} op instances, evaluator and projection equal to the definitions", isa.ops.iter().map(|o| o.instances.len()).sum::<usize>());
}

//! V8 as an independent oracle: the fragment encoded as WebAssembly binary
//! modules, validated and run by `node`.
//!
//! These tests need `node` on the path and are opt-in:
//! `cargo test -p fission-pcode --lib stack_elaboration -- --ignored`.

use super::*;
use std::io::Write as _;
use std::process::{Command, Stdio};

fn uleb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn sleb(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            return;
        }
    }
}

fn valtype(t: ValType) -> u8 {
    match t {
        ValType::I32 => 0x7f,
        ValType::I64 => 0x7e,
    }
}

struct Encoder {
    /// Function types: index 0 is the function's own.
    types: Vec<(Vec<ValType>, Vec<ValType>)>,
}

impl Encoder {
    fn block_type(&mut self, out: &mut Vec<u8>, block: &BlockType) {
        match (block.params.as_slice(), block.results.as_slice()) {
            ([], []) => out.push(0x40),
            ([], [t]) => out.push(valtype(*t)),
            _ => {
                let key = (block.params.clone(), block.results.clone());
                let index = match self.types.iter().position(|t| *t == key) {
                    Some(index) => index,
                    None => {
                        self.types.push(key);
                        self.types.len() - 1
                    }
                };
                sleb(out, index as i64);
            }
        }
    }

    fn body(&mut self, out: &mut Vec<u8>, body: &[Instr]) {
        for instr in body {
            self.instr(out, instr);
        }
    }

    fn instr(&mut self, out: &mut Vec<u8>, instr: &Instr) {
        let wide = |t: &ValType| *t == ValType::I64;
        match instr {
            Instr::Const(ValType::I32, v) => {
                out.push(0x41);
                sleb(out, i64::from(*v as u32 as i32));
            }
            Instr::Const(ValType::I64, v) => {
                out.push(0x42);
                sleb(out, *v as i64);
            }
            Instr::LocalGet(i) | Instr::LocalSet(i) | Instr::LocalTee(i) => {
                out.push(match instr {
                    Instr::LocalGet(_) => 0x20,
                    Instr::LocalSet(_) => 0x21,
                    _ => 0x22,
                });
                uleb(out, u64::from(*i));
            }
            Instr::Drop => out.push(0x1a),
            Instr::Select => out.push(0x1b),
            Instr::Eqz(t) => out.push(if wide(t) { 0x50 } else { 0x45 }),
            Instr::Compare(t, op) => {
                let index = [
                    RelOp::Eq,
                    RelOp::Ne,
                    RelOp::LtS,
                    RelOp::LtU,
                    RelOp::GtS,
                    RelOp::GtU,
                    RelOp::LeS,
                    RelOp::LeU,
                    RelOp::GeS,
                    RelOp::GeU,
                ]
                .iter()
                .position(|o| o == op)
                .expect("listed") as u8;
                out.push(if wide(t) { 0x51 } else { 0x46 } + index);
            }
            Instr::Binary(t, op) => {
                let index = [
                    BinOp::Add,
                    BinOp::Sub,
                    BinOp::Mul,
                    BinOp::DivS,
                    BinOp::DivU,
                    BinOp::RemS,
                    BinOp::RemU,
                    BinOp::And,
                    BinOp::Or,
                    BinOp::Xor,
                    BinOp::Shl,
                    BinOp::ShrS,
                    BinOp::ShrU,
                ]
                .iter()
                .position(|o| o == op)
                .expect("listed") as u8;
                out.push(if wide(t) { 0x7c } else { 0x6a } + index);
            }
            Instr::Convert(Conversion::WrapI64) => out.push(0xa7),
            Instr::Convert(Conversion::ExtendI32S) => out.push(0xac),
            Instr::Convert(Conversion::ExtendI32U) => out.push(0xad),
            Instr::Block(block, body) | Instr::Loop(block, body) => {
                out.push(if matches!(instr, Instr::Loop(..)) {
                    0x03
                } else {
                    0x02
                });
                self.block_type(out, block);
                self.body(out, body);
                out.push(0x0b);
            }
            Instr::If(block, then_body, else_body) => {
                out.push(0x04);
                self.block_type(out, block);
                self.body(out, then_body);
                if !else_body.is_empty() {
                    out.push(0x05);
                    self.body(out, else_body);
                }
                out.push(0x0b);
            }
            Instr::Br(depth) | Instr::BrIf(depth) => {
                out.push(if matches!(instr, Instr::Br(_)) {
                    0x0c
                } else {
                    0x0d
                });
                uleb(out, u64::from(*depth));
            }
            Instr::Return => out.push(0x0f),
            Instr::Unreachable => out.push(0x00),
        }
    }
}

fn section(out: &mut Vec<u8>, id: u8, content: &[u8]) {
    out.push(id);
    uleb(out, content.len() as u64);
    out.extend_from_slice(content);
}

/// `function` as a module exporting it as `f`.
pub(super) fn encode_module(function: &StackFunction) -> Vec<u8> {
    let mut encoder = Encoder {
        types: vec![(function.params.clone(), function.results.clone())],
    };
    let mut code = Vec::new();
    // Locals in runs of one type.
    let mut runs: Vec<(u64, ValType)> = Vec::new();
    for &t in &function.locals {
        match runs.last_mut() {
            Some((count, last)) if *last == t => *count += 1,
            _ => runs.push((1, t)),
        }
    }
    uleb(&mut code, runs.len() as u64);
    for (count, t) in runs {
        uleb(&mut code, count);
        code.push(valtype(t));
    }
    encoder.body(&mut code, &function.body);
    code.push(0x0b);

    let mut module = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let mut types = Vec::new();
    uleb(&mut types, encoder.types.len() as u64);
    for (params, results) in &encoder.types {
        types.push(0x60);
        uleb(&mut types, params.len() as u64);
        types.extend(params.iter().map(|&t| valtype(t)));
        uleb(&mut types, results.len() as u64);
        types.extend(results.iter().map(|&t| valtype(t)));
    }
    section(&mut module, 1, &types);
    section(&mut module, 3, &[1, 0]);
    section(&mut module, 7, &[1, 1, b'f', 0x00, 0x00]);
    let mut codes = vec![1];
    uleb(&mut codes, code.len() as u64);
    codes.extend(code);
    section(&mut module, 10, &codes);
    module
}

const RUNNER: &str = r#"
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = [];
for (const m of input) {
  const bytes = new Uint8Array(m.bytes);
  const valid = WebAssembly.validate(bytes);
  const entry = { valid, runs: [] };
  if (valid && m.runs.length > 0) {
    const f = new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports.f;
    for (const args of m.runs) {
      const call = args.map((a, i) => m.params[i] === 'i64'
        ? BigInt.asIntN(64, BigInt(a)) : Number(BigInt.asIntN(32, BigInt(a))));
      try {
        let r = f(...call);
        if (m.results.length === 0) r = [];
        else if (m.results.length === 1) r = [r];
        entry.runs.push(r.map((v, i) => m.results[i] === 'i64'
          ? BigInt.asUintN(64, v).toString() : (v >>> 0).toString()));
      } catch (e) {
        entry.runs.push(e instanceof WebAssembly.RuntimeError ? 'trap' : 'error: ' + e);
      }
    }
  }
  out.push(entry);
}
process.stdout.write(JSON.stringify(out));
"#;

/// What V8 says about one module: whether it validates, and per run the
/// outcome (`None` for an error that is neither a result nor a trap).
pub(super) struct V8Verdict {
    pub(super) valid: bool,
    pub(super) runs: Vec<Option<Outcome>>,
}

fn type_name(t: &ValType) -> &'static str {
    match t {
        ValType::I32 => "i32",
        ValType::I64 => "i64",
    }
}

/// Validate and run every module in V8, in one `node` process.
pub(super) fn v8(batch: &[(&StackFunction, Vec<Vec<u64>>)]) -> Vec<V8Verdict> {
    let input: Vec<serde_json::Value> = batch
        .iter()
        .map(|(function, runs)| {
            serde_json::json!({
                "bytes": encode_module(function),
                "params": function.params.iter().map(type_name).collect::<Vec<_>>(),
                "results": function.results.iter().map(type_name).collect::<Vec<_>>(),
                "runs": runs.iter().map(|args| args.iter().map(u64::to_string).collect::<Vec<_>>()).collect::<Vec<_>>(),
            })
        })
        .collect();
    let script =
        std::env::temp_dir().join(format!("fission_wasm_runner_{}.js", std::process::id()));
    std::fs::write(&script, RUNNER).expect("write runner");
    let mut child = Command::new("node")
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node on the path (these tests are opt-in)");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(serde_json::Value::Array(input).to_string().as_bytes())
        .expect("send modules");
    let output = child.wait_with_output().expect("node finishes");
    assert!(output.status.success(), "node failed");
    let parsed: Vec<serde_json::Value> =
        serde_json::from_slice(&output.stdout).expect("runner output is JSON");
    parsed
        .into_iter()
        .map(|entry| V8Verdict {
            valid: entry["valid"].as_bool().expect("bool"),
            runs: entry["runs"]
                .as_array()
                .expect("array")
                .iter()
                .map(|run| match run {
                    serde_json::Value::String(s) if s == "trap" => Some(Outcome::Trapped),
                    serde_json::Value::Array(values) => Some(Outcome::Returned(
                        values
                            .iter()
                            .map(|v| v.as_str().expect("string").parse().expect("number"))
                            .collect(),
                    )),
                    _ => None,
                })
                .collect(),
        })
        .collect()
}

/// A small random change to a valid function: usually invalid, sometimes
/// not. Returns a description of the change.
pub(super) fn mutate(function: &mut StackFunction, rng: &mut Rng) -> String {
    /// Each body as the path of (instruction index, arm) steps to it.
    fn paths(body: &[Instr], prefix: &mut Vec<(usize, usize)>, out: &mut Vec<Vec<(usize, usize)>>) {
        out.push(prefix.clone());
        for (index, instr) in body.iter().enumerate() {
            let arms: Vec<&Vec<Instr>> = match instr {
                Instr::Block(_, inner) | Instr::Loop(_, inner) => vec![inner],
                Instr::If(_, then_body, else_body) => vec![then_body, else_body],
                _ => vec![],
            };
            for (arm, inner) in arms.into_iter().enumerate() {
                prefix.push((index, arm));
                paths(inner, prefix, out);
                prefix.pop();
            }
        }
    }
    fn body_at<'a>(body: &'a mut Vec<Instr>, path: &[(usize, usize)]) -> &'a mut Vec<Instr> {
        let Some(&(index, arm)) = path.first() else {
            return body;
        };
        let inner = match &mut body[index] {
            Instr::Block(_, inner) | Instr::Loop(_, inner) => inner,
            Instr::If(_, then_body, else_body) => {
                if arm == 0 {
                    then_body
                } else {
                    else_body
                }
            }
            _ => unreachable!("paths name structured instructions"),
        };
        body_at(inner, &path[1..])
    }
    let mut all = Vec::new();
    paths(&function.body, &mut Vec::new(), &mut all);
    let path = all[rng.below(all.len() as u64) as usize].clone();
    let add_result = rng.below(7) == 5;
    if add_result {
        function.results.push(ValType::I64);
        return "add a result".to_string();
    }
    let body = body_at(&mut function.body, &path);
    let simple = [
        Instr::Drop,
        Instr::Select,
        Instr::Const(ValType::I32, 3),
        Instr::Const(ValType::I64, 3),
        Instr::Binary(ValType::I32, BinOp::Add),
        Instr::Binary(ValType::I64, BinOp::Add),
        Instr::Eqz(ValType::I64),
        Instr::Convert(Conversion::WrapI64),
        Instr::Return,
        Instr::Br(0),
        Instr::BrIf(1),
        Instr::LocalSet(0),
    ];
    let at = rng.below(body.len() as u64 + 1) as usize;
    match rng.below(7) {
        0 if !body.is_empty() => {
            let at = at.min(body.len() - 1);
            format!("delete {:?}", body.remove(at))
        }
        1 => {
            let instr = simple[rng.below(simple.len() as u64) as usize].clone();
            let text = format!("insert {instr:?}");
            body.insert(at, instr);
            text
        }
        2 if !body.is_empty() => {
            let at = at.min(body.len() - 1);
            let flip = |t: &mut ValType| {
                *t = if *t == ValType::I32 {
                    ValType::I64
                } else {
                    ValType::I32
                }
            };
            match &mut body[at] {
                Instr::Const(t, _) | Instr::Eqz(t) | Instr::Binary(t, _) | Instr::Compare(t, _) => {
                    flip(t);
                }
                Instr::Block(b, _) | Instr::Loop(b, _) | Instr::If(b, _, _) => {
                    match b.results.first_mut().or(b.params.first_mut()) {
                        Some(t) => flip(t),
                        None => b.results.push(ValType::I32),
                    }
                }
                other => *other = Instr::Drop,
            }
            format!("retype at {at}")
        }
        3 if !body.is_empty() => {
            let at = at.min(body.len() - 1);
            match &mut body[at] {
                Instr::Br(d) | Instr::BrIf(d) => *d += 1 + rng.below(2) as u32,
                Instr::LocalGet(i) | Instr::LocalSet(i) | Instr::LocalTee(i) => {
                    *i = rng.below(12) as u32;
                }
                Instr::If(_, _, else_body) => else_body.clear(),
                Instr::Block(b, _) | Instr::Loop(b, _) => {
                    let t = b.params.pop();
                    b.results.extend(t);
                }
                other => *other = Instr::Unreachable,
            }
            format!("renumber at {at}")
        }
        4 if body.len() >= 2 => {
            let at = at.min(body.len() - 2);
            body.swap(at, at + 1);
            format!("swap at {at}")
        }
        _ => {
            body.insert(at, Instr::Unreachable);
            "insert unreachable".to_string()
        }
    }
}

#[test]
#[ignore = "needs node (V8); run with --ignored"]
fn v8_runs_every_program_the_way_the_reference_does() {
    let functions: Vec<StackFunction> = (0..1500)
        .map(|seed| random_function(seed, Dialect::Full))
        .collect();
    let batch: Vec<(&StackFunction, Vec<Vec<u64>>)> = functions
        .iter()
        .map(|f| {
            (
                f,
                (0..12)
                    .map(|run| arguments(f, run, Dialect::Full))
                    .collect(),
            )
        })
        .collect();
    let verdicts = v8(&batch);
    let (mut runs, mut traps) = (0u64, 0u64);
    for ((function, runs_of), verdict) in batch.iter().zip(&verdicts) {
        assert!(
            verdict.valid,
            "V8 rejects a generated function\n{function:#?}"
        );
        for (args, got) in runs_of.iter().zip(&verdict.runs) {
            let expected = interpret(function, args, FUEL).expect("terminates");
            assert_eq!(
                got.as_ref(),
                Some(&expected),
                "args {args:?}\n{function:#?}"
            );
            runs += 1;
            traps += u64::from(expected == Outcome::Trapped);
        }
    }
    eprintln!(
        "V8: {} functions valid, {runs} runs ({traps} trap) equal to the reference interpreter",
        functions.len()
    );
}

#[test]
#[ignore = "needs node (V8); run with --ignored"]
fn the_validator_agrees_with_v8_on_mutated_programs() {
    let mut rng = Rng(0x1239);
    let mut mutants = Vec::new();
    for seed in 0..3000 {
        let mut function = random_function(seed, Dialect::Full);
        let change = mutate(&mut function, &mut rng);
        mutants.push((function, change));
    }
    let batch: Vec<(&StackFunction, Vec<Vec<u64>>)> =
        mutants.iter().map(|(f, _)| (f, Vec::new())).collect();
    let verdicts = v8(&batch);
    let mut counts = std::collections::BTreeMap::<&str, u64>::new();
    let mut rejected_by_kind = std::collections::BTreeMap::<String, u64>::new();
    for ((function, change), verdict) in mutants.iter().zip(&verdicts) {
        let ours = validate(function);
        assert_eq!(
            ours.is_ok(),
            verdict.valid,
            "{change}: ours {ours:?}, V8 valid {}\n{function:#?}",
            verdict.valid
        );
        *counts
            .entry(if verdict.valid { "valid" } else { "invalid" })
            .or_default() += 1;
        if let Err(error) = ours {
            let kind = format!("{error:?}");
            let kind = kind.split([' ', '{']).next().unwrap_or("").to_string();
            *rejected_by_kind.entry(kind).or_default() += 1;
        }
    }
    eprintln!(
        "mutants: {} checked, verdicts equal to V8's: {counts:?}; rejections by kind {rejected_by_kind:?}",
        mutants.len()
    );
}

#[test]
#[ignore = "needs node (V8); run with --ignored"]
fn the_hand_written_cases_get_the_same_verdict_from_v8() {
    let cases = super::validation::cases();
    let batch: Vec<(&StackFunction, Vec<Vec<u64>>)> =
        cases.iter().map(|(_, f, _)| (f, Vec::new())).collect();
    let verdicts = v8(&batch);
    for ((name, function, expected), verdict) in cases.iter().zip(&verdicts) {
        assert_eq!(expected.is_ok(), verdict.valid, "{name}\n{function:#?}");
    }
    eprintln!("hand-written cases: {} verdicts equal to V8's", cases.len());
}

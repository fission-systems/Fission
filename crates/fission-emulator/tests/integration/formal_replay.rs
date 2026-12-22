//! The Rust side of the Lean comparison of time travel (FVI-19).
//!
//! Each input line is a small x86-64 program and a list of things that a
//! debugger does with it: run, step, record, change the machine by hand, seek.
//! A real emulator does them and answers, after every one, with its registers,
//! memory, taint labels and recorded steps, and at the end with what its
//! snapshots hold. A second kind of session saves and restores the checkpoints
//! of symbolic runs. Expected results stay in the runner:
//! `formal/conformance/replay_run.py`, which also describes the format.

use fission_emulator::concolic::ConcolicPathState;
use fission_emulator::core::TtdSeekRefused;
use fission_emulator::pcode::page_map::prot;
use fission_emulator::{BareMetalEnv, Emulator, MachineState};
use fission_ttd::{ExecutionSnapshot, MemoryDelta, ShadowDelta, TTDRecorder};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use crate::formal_pcode::hex;

const CODE: u64 = 0x10_0000;
const DATA: u64 = 0x20_0000;
/// Every access of a program and every change by hand falls into these bytes.
const WINDOW: u64 = 0x20;
const REGISTERS: [&str; 4] = ["RAX", "RCX", "RDX", "RBX"];
/// The names of the four taint sources, each a bit of an answer's digit.
const LABELS: [&str; 4] = ["a", "b", "c", "d"];

fn number(text: &str) -> u64 {
    text.parse()
        .unwrap_or_else(|_| panic!("not a number: {text}"))
}

/// `op reg, [at]` or `op [at], reg`, with the address in the instruction.
fn instruction(text: &str) -> Vec<u8> {
    let fields: Vec<&str> = text.split(':').collect();
    let [name, reg, at] = fields[..] else {
        panic!("malformed instruction {text}");
    };
    let mut code: Vec<u8> = match name {
        "s1" => vec![0x88],
        "s2" => vec![0x66, 0x89],
        "s4" => vec![0x89],
        "s8" => vec![0x48, 0x89],
        "load" => vec![0x48, 0x8b],
        "add" => vec![0x48, 0x01],
        _ => panic!("unknown instruction {text}"),
    };
    code.extend([0x04 | (number(reg) as u8) << 3, 0x25]);
    code.extend(((DATA + number(at)) as u32).to_le_bytes());
    code
}

struct Session<'a> {
    /// How many snapshots the recorder keeps.
    cap: usize,
    /// Run again with a snapshot about every so many instructions, unless 0.
    interval: u64,
    code: Vec<u8>,
    /// Where each instruction starts. The last one jumps back to the first.
    starts: Vec<u64>,
    actions: Vec<&'a str>,
}

impl<'a> Session<'a> {
    fn new(cap: &str, interval: &str, program: &str, actions: &'a str) -> Self {
        let (mut code, mut starts) = (Vec::new(), Vec::new());
        for text in program.split(',') {
            starts.push(CODE + code.len() as u64);
            code.extend(instruction(text));
        }
        starts.push(CODE + code.len() as u64);
        let back = -(code.len() as i32 + 5);
        code.push(0xe9);
        code.extend(back.to_le_bytes());
        Self {
            cap: number(cap) as usize,
            interval: number(interval),
            code,
            starts,
            actions: actions.split(',').collect(),
        }
    }

    fn machine(&self) -> Emulator {
        let mut state = MachineState::new().with_page_faults(true);
        state.page_map.map_region(CODE, 0x1000, prot::RX, true);
        state.page_map.map_region(DATA, 0x1000, prot::RW, true);
        state.write_ram_unprotected(CODE, &self.code).unwrap();
        let env = Box::new(BareMetalEnv::new());
        let mut emu = Emulator::from_image(state, "x86:LE:64:default", "ELF", env).unwrap();
        emu.pc = CODE;
        for (i, name) in (3..).zip(REGISTERS) {
            emu.write_register_u64(name, 0x0102_0304_0506_0708 * i)
                .unwrap();
        }
        emu
    }

    /// Step, instruction, registers, memory and every byte's labels.
    fn seen(&self, emu: &mut Emulator) -> String {
        let (ram, registers) = (emu.state.ram_space(), emu.state.register_space());
        let at = self.starts.iter().position(|start| *start == emu.pc);
        let at = at.unwrap_or_else(|| panic!("{:#x} is inside an instruction", emu.pc));
        let values = REGISTERS.map(|name| emu.read_register_u64(name).unwrap());
        let memory = emu
            .state
            .read_space_readonly(ram, DATA, WINDOW as usize)
            .unwrap();
        let labels = |space: u64, start: u64, len: u64| -> String {
            (start..start + len)
                .map(|at| digit(emu, emu.state.get_shadow_memory(space, at)))
                .collect()
        };
        format!(
            "{}:{at}:{}:{}:{}:{}",
            emu.inst_count,
            values.map(|value| hex(&value.to_be_bytes())).join("."),
            hex(&memory),
            labels(registers, 0, 8 * REGISTERS.len() as u64),
            labels(ram, DATA, WINDOW),
        )
    }
}

/// The sources behind a taint set, as a hexadecimal digit.
fn digit(emu: &Emulator, set: Option<u32>) -> String {
    let labels = set.map(|set| emu.taint.labels(set)).unwrap_or_default();
    let bit = |label: &String| 1 << LABELS.iter().position(|known| known == label).unwrap();
    format!("{:x}", labels.iter().map(bit).sum::<u32>())
}

/// What a debugger can do to any machine, recorded or not. A change by hand
/// is a register and a byte of memory, or a label on a range. Whether the
/// action was one.
fn touch(emu: &mut Emulator, fields: &[&str]) -> bool {
    match fields {
        ["hand", reg, value, at, byte] => {
            let name = REGISTERS[number(reg) as usize];
            emu.write_register_u64(name, number(value)).unwrap();
            let ram = emu.state.ram_space();
            let byte = number(byte) as u8;
            emu.state
                .write_space(ram, DATA + number(at), &[byte])
                .unwrap();
        }
        ["mark", at, len, label] => {
            let label = LABELS[number(label) as usize];
            emu.taint_range(DATA + number(at), number(len), label);
        }
        _ => return false,
    }
    true
}

/// Go forward, as one run or one instruction at a time.
fn forward(emu: &mut Emulator, fields: &[&str]) -> bool {
    match fields {
        ["run", count] => {
            emu.max_inst = Some(emu.inst_count + number(count));
            emu.run().unwrap();
            emu.max_inst = None;
        }
        ["step", count] => {
            for _ in 0..number(count) {
                emu.step_instruction().unwrap();
            }
        }
        _ => return false,
    }
    true
}

/// Whether a seek arrived. The only refusal the model knows is a target
/// before the first snapshot.
fn seek(emu: &mut Emulator, target: u64) -> bool {
    let Err(error) = emu.ttd_seek(target) else {
        return true;
    };
    match error.downcast_ref::<TtdSeekRefused>() {
        Some(TtdSeekRefused::BeforeRetainedHistory { .. }) => false,
        _ => panic!("seek to {target}: {error:#}"),
    }
}

/// Record with no bytes to spare: every other snapshot goes.
fn squeeze(emu: &mut Emulator) {
    let budget = emu.ttd_runtime_budget_bytes();
    emu.set_ttd_runtime_budget_bytes(0);
    emu.record_ttd_snapshot();
    emu.set_ttd_runtime_budget_bytes(budget);
}

/// One action of a recorded session, and whether it was accepted.
fn act(emu: &mut Emulator, action: &str) -> bool {
    let fields: Vec<&str> = action.split(':').collect();
    if touch(emu, &fields) {
        emu.ttd_commit_hand_change();
        return true;
    }
    if forward(emu, &fields) {
        return true;
    }
    match fields[..] {
        ["record"] => emu.record_ttd_snapshot(),
        ["squeeze"] => squeeze(emu),
        ["seek", target] => return seek(emu, number(target)),
        _ => panic!("unknown action {action}"),
    }
    true
}

/// The answer to each action, and the machine at the end.
fn travel(session: &Session, interval: u64) -> (Vec<String>, Emulator) {
    let mut emu = session.machine();
    emu.ttd = TTDRecorder::with_max_snapshots(session.cap);
    let mut emu = emu.with_ttd(interval);
    emu.record_ttd_snapshot();
    let mut answers = Vec::new();
    for action in &session.actions {
        let verdict = if act(&mut emu, action) { "+" } else { "-" };
        answers.push(format!("{verdict}{}", session.seen(&mut emu)));
        if interval == u64::MAX {
            let held: Vec<String> = emu
                .ttd
                .snapshots_iter()
                .map(|s| s.step_index.to_string())
                .collect();
            let last = answers.last_mut().unwrap();
            *last = format!("{last}:{}", held.join("."));
        }
    }
    (answers, emu)
}

/// The bytes and labels that a snapshot's writes touched, by the kind and
/// place that an answer shows: the first old and the last new value.
#[derive(Default)]
struct Touched(BTreeMap<(char, u64), (String, String)>);

impl Touched {
    fn note(&mut self, key: (char, u64), old: String, new: String) {
        self.0.entry(key).or_insert((old, String::new())).1 = new;
    }

    fn memory(&mut self, delta: &MemoryDelta) {
        assert_eq!(delta.old_value.len(), delta.new_value.len());
        let bytes = delta.old_value.iter().zip(&delta.new_value);
        for (at, (old, new)) in (delta.address - DATA..).zip(bytes) {
            self.note(('m', at), format!("{old:02x}"), format!("{new:02x}"));
        }
    }

    fn label(&mut self, emu: &Emulator, delta: &ShadowDelta) {
        let key = if delta.space_id == emu.state.ram_space() {
            ('l', delta.address - DATA)
        } else {
            ('r', delta.address)
        };
        self.note(key, digit(emu, delta.old_node), digit(emu, delta.new_node));
    }
}

/// Whether an answer shows this label: that of memory or of one of its
/// registers. Labels of flags and temporaries change too.
fn shown(emu: &Emulator, delta: &ShadowDelta) -> bool {
    let registers = 0..8 * REGISTERS.len() as u64;
    delta.space_id == emu.state.ram_space()
        || delta.space_id == emu.state.register_space() && registers.contains(&delta.address)
}

/// Each byte that a snapshot's writes changed since the one before it.
fn changes(emu: &Emulator, snapshot: &ExecutionSnapshot) -> String {
    let mut touched = Touched::default();
    for delta in &snapshot.memory_deltas {
        touched.memory(delta);
    }
    for delta in snapshot.shadow_deltas.iter().filter(|d| shown(emu, d)) {
        touched.label(emu, delta);
    }
    let changed: Vec<String> = touched
        .0
        .into_iter()
        .filter(|(_, (old, new))| old != new)
        .map(|((kind, at), (old, new))| format!("{kind}{at}={old}>{new}"))
        .collect();
    if changed.is_empty() {
        "-".into()
    } else {
        changed.join(";")
    }
}

/// What the recorder holds. Nothing reads the writes of the first snapshot.
fn snapshots(emu: &Emulator) -> String {
    let rows: Vec<String> = emu
        .ttd
        .snapshots_iter()
        .enumerate()
        .map(|(i, snapshot)| {
            let value = |name: &&str| hex(&snapshot.registers.get(name).unwrap().to_be_bytes());
            let registers: Vec<String> = REGISTERS.iter().map(value).collect();
            let writes = if i == 0 {
                "-".into()
            } else {
                changes(emu, snapshot)
            };
            format!(
                "{}:{}:{}:{writes}",
                snapshot.step_index,
                u8::from(snapshot.changed),
                registers.join(".")
            )
        })
        .collect();
    rows.join("/")
}

/// A session with the checkpoints of the symbolic explorer, and no recorder.
fn branch(session: &Session) -> Vec<String> {
    let mut emu = session.machine();
    let mut saved: Vec<ConcolicPathState> = Vec::new();
    let mut answers = Vec::new();
    for action in &session.actions {
        let fields: Vec<&str> = action.split(':').collect();
        match fields[..] {
            ["save"] => saved.push(ConcolicPathState::capture(&emu).unwrap()),
            ["load", i] => {
                let checkpoint = &saved[number(i) as usize];
                checkpoint.restore(&mut emu).unwrap();
                let now = ConcolicPathState::capture(&emu).unwrap();
                assert!(now.exact_eq(checkpoint, &emu), "not the checkpoint");
            }
            _ => assert!(touch(&mut emu, &fields) || forward(&mut emu, &fields)),
        }
        answers.push(format!("+{}:-", session.seen(&mut emu)));
    }
    answers
}

fn observe(line: &str) -> String {
    let fields: Vec<&str> = line.split(' ').collect();
    let [id, kind, cap, interval, program, actions] = fields[..] else {
        panic!("malformed session {line}");
    };
    let session = Session::new(cap, interval, program, actions);
    if kind == "branch" {
        return format!("{id} {} -", branch(&session).join("|"));
    }
    assert_eq!(kind, "travel");
    let (answers, emu) = travel(&session, u64::MAX);
    if session.interval > 0 {
        let (recorded, _) = travel(&session, session.interval);
        for (answer, other) in answers.iter().zip(&recorded) {
            let same = answer.rsplit_once(':').unwrap().0;
            assert_eq!(same, other, "a recording run changed {line}");
        }
    }
    format!("{id} {} {}", answers.join("|"), snapshots(&emu))
}

/// One observation of a program whose only write is byte 1. `rest` is the byte,
/// its label and the recorded steps.
fn row(at: &str, rest: [&str; 3]) -> String {
    let registers = "0306090c0f121518.04080c1014181c20.050a0f14191e2328.060c12181e242a30";
    let [byte, label, held] = rest;
    let (memory, labels) = ("0".repeat(60), "0".repeat(30));
    format!("{at}:{registers}:00{byte}{memory}:00{labels}:0{label}{labels}:{held}")
}

#[test]
fn sessions_report_machines_and_snapshots() {
    let registers = "0306090c0f121518.04080c1014181c20.050a0f14191e2328.060c12181e242a30";
    // AL is 0x18 and has no label. The store at step 3 takes the mark away.
    let rows = [
        row("+1:1", ["18", "0", "0"]),
        row("+1:1", ["18", "4", "0.1"]),
        row("+4:0", ["18", "0", "0.1"]),
        row("+4:0", ["18", "0", "0.1.4"]),
        row("+0:0", ["00", "0", "0.1.4"]),
        row("+2:0", ["18", "4", "0.1.4"]),
    ];
    let snapshots =
        format!("0:0:{registers}:-/1:1:{registers}:l1=0>4;m1=00>18/4:0:{registers}:l1=4>0");
    assert_eq!(
        observe("7 travel 9 2 s1:0:1 step:1,mark:1:1:2,run:3,record,seek:0,seek:2"),
        format!("7 {} {snapshots}", rows.join("|"))
    );
    // Room for one snapshot. The start is out of reach, and nothing moves.
    let rows = [
        row("+1:1", ["18", "0", "0"]),
        row("+1:1", ["18", "0", "1"]),
        row("-1:1", ["18", "0", "1"]),
    ];
    assert_eq!(
        observe("8 travel 1 0 s1:0:1 run:1,record,seek:0"),
        format!("8 {} 1:0:{registers}:-", rows.join("|"))
    );
    let rows = [
        row("+1:1", ["18", "0", "-"]),
        row("+1:1", ["18", "0", "-"]),
        row("+1:1", ["18", "1", "-"]),
        row("+1:1", ["18", "0", "-"]),
    ];
    assert_eq!(
        observe("9 branch 0 0 s1:0:1 run:1,save,mark:1:1:0,load:0"),
        format!("9 {} -", rows.join("|"))
    );
}

#[test]
#[ignore = "requires the session stream from formal/conformance/replay_run.py"]
fn export_replay_sessions() -> std::io::Result<()> {
    let dir = std::env::var_os("FISSION_FVI_DIR").expect("runner directory");
    let dir = std::path::Path::new(&dir);
    let input = std::io::BufReader::new(std::fs::File::open(dir.join("input.txt"))?);
    let mut output = std::io::BufWriter::new(std::fs::File::create_new(dir.join("rust.txt"))?);
    let mut count = 0;
    for line in input.lines() {
        writeln!(output, "{}", observe(&line?))?;
        count += 1;
    }
    assert!(count > 0, "empty session stream");
    output.flush()
}

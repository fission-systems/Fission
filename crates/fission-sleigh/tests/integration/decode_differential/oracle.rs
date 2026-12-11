//! The two independent decoders: LLVM's (`llvm-mc --disassemble`) and GNU
//! binutils' (`objdump -b binary -D`). Both run as external processes, never
//! linked (z3's pattern: the path comes from FISSION_LLVM_MC /
//! FISSION_OBJDUMP), on many cases per process.
//!
//! # llvm-mc
//!
//! `llvm-mc` prints instructions without addresses or lengths, so the input
//! is shaped to make both recoverable. Each case is fed as atomic blocks
//! (`[0x.. 0x..]`, inside which the decoder does not resynchronise after an
//! invalid encoding) holding the case's first `k` bytes, for every `k` that
//! is a multiple of the ISA's unit. The shortest prefix that decodes is the
//! first instruction's length: with fewer bytes than an instruction needs,
//! the decoder fails. After every block comes a marker block of three fixed
//! instructions; the marker's printed lines end the block's output.
//! (A T32 marker starts with four nops, which close any IT block a case
//! opened: LLVM's Thumb decoder carries IT state from one instruction to the
//! next.)
//!
//! # objdump
//!
//! objdump prints addresses, so the cases go into one raw image, one slot per
//! case: the case's bytes and then valid filler instructions, so that what
//! the case's leftover bytes decode to cannot run into the next slot. The
//! instruction printed at a slot's address is the case's answer, and its
//! length is the distance to the next printed instruction. An instruction
//! that runs past the case's own bytes counts as invalid, as it does for
//! Fission and llvm-mc, which only see the case's bytes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::decode_differential::isa::{Isa, LlvmBranch};
use crate::decode_differential::verdict::Answer;

#[derive(Clone, Debug)]
pub struct Case {
    pub id: String,
    pub bytes: Vec<u8>,
    pub address: u64,
}

/// x86 prefixes both tools may print as a token of their own.
const X86_PREFIXES: &[&str] = &[
    "lock", "rep", "repe", "repz", "repne", "repnz", "data16", "data32", "addr16", "addr32", "cs",
    "ds", "es", "ss", "fs", "gs", "bnd", "notrack", "xacquire", "xrelease", "rex64", "{vex}",
    "{vex2}", "{vex3}", "{evex}",
];

fn is_x86(isa: &Isa) -> bool {
    isa.llvm_branch == LlvmBranch::X86
}

fn is_x86_prefix(token: &str) -> bool {
    X86_PREFIXES.contains(&token) || token == "rex" || token.starts_with("rex.")
}

/// A line made only of prefixes: `lock`, `rex.W`, or LLVM's `addr32\taddr32`
/// for a prefix with nothing decodable after it.
fn is_x86_prefix_line(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut tokens = lower.split_whitespace().peekable();
    tokens.peek().is_some() && tokens.all(is_x86_prefix)
}

fn strip_comment<'a>(isa: &Isa, text: &'a str) -> &'a str {
    let cut = isa
        .comments
        .iter()
        .filter_map(|marker| text.find(marker))
        .min()
        .unwrap_or(text.len());
    text[..cut].trim()
}

/// `(mnemonic, operands)`, the mnemonic lower case; x86 prefix tokens are
/// skipped.
fn split_mnemonic(isa: &Isa, text: &str) -> (String, String) {
    let mut rest = text.trim();
    loop {
        let (token, after) = match rest.find(char::is_whitespace) {
            Some(i) => (&rest[..i], rest[i..].trim()),
            None => (rest, ""),
        };
        if is_x86(isa) && is_x86_prefix(&token.to_ascii_lowercase()) && !after.is_empty() {
            rest = after;
            continue;
        }
        return (token.to_ascii_lowercase(), after.to_string());
    }
}

fn last_operand(operands: &str) -> &str {
    let last = operands.rsplit(',').next().unwrap_or("").trim();
    let last = last.split('<').next().unwrap_or("").trim();
    last.rsplit(char::is_whitespace).next().unwrap_or("")
}

fn parse_signed(s: &str) -> Option<i64> {
    let (negative, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let magnitude = match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => digits.parse::<u64>().ok()?,
    };
    let value = magnitude as i64;
    Some(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

/// The target `llvm-mc` printed for a direct branch at `address` of `len`
/// bytes, from its last operand.
pub fn llvm_target(
    isa: &Isa,
    address: u64,
    len: usize,
    mnemonic: &str,
    operand: &str,
) -> Option<u64> {
    let operand = operand.strip_prefix('#').unwrap_or(operand);
    let target = if let Some(dot) = operand.strip_prefix('.') {
        if isa.llvm_branch != LlvmBranch::Ppc {
            return None;
        }
        address.wrapping_add(parse_signed(dot)? as u64)
    } else {
        let v = parse_signed(operand)? as u64;
        match isa.llvm_branch {
            LlvmBranch::X86 => address.wrapping_add(len as u64).wrapping_add(v),
            LlvmBranch::Own => address.wrapping_add(v),
            LlvmBranch::Arm => address.wrapping_add(8).wrapping_add(v),
            LlvmBranch::Thumb if mnemonic.starts_with("blx") => {
                (address.wrapping_add(4) & !3).wrapping_add(v)
            }
            LlvmBranch::Thumb => address.wrapping_add(4).wrapping_add(v),
            LlvmBranch::Mips if matches!(mnemonic, "j" | "jal" | "jalx") => {
                (address.wrapping_add(4) & !0x0fff_ffff) | (v & 0x0fff_ffff)
            }
            LlvmBranch::Mips => address.wrapping_add(v),
            // A bare number is an absolute branch (`ba`, `bla`, `bca`).
            LlvmBranch::Ppc => v,
        }
    };
    Some(isa.mask(target))
}

/// The target objdump printed (always an absolute `0x...` address).
pub fn objdump_target(isa: &Isa, operand: &str) -> Option<u64> {
    let hex = operand
        .strip_prefix('#')
        .unwrap_or(operand)
        .strip_prefix("0x")?;
    u64::from_str_radix(hex, 16).ok().map(|v| isa.mask(v))
}

fn valid_answer(
    isa: &Isa,
    text: &str,
    len: usize,
    target_of: impl Fn(&str, &str) -> Option<u64>,
) -> Answer {
    let code = strip_comment(isa, text);
    let (mnemonic, operands) = split_mnemonic(isa, code);
    let target = if (isa.is_branch)(&mnemonic) {
        target_of(&mnemonic, last_operand(&operands))
    } else {
        None
    };
    Answer::Valid {
        len,
        target,
        mnemonic,
        text: text.trim().replace('\t', " "),
    }
}

// ── llvm-mc ─────────────────────────────────────────────────────────────────

fn block(bytes: &[u8]) -> String {
    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:#04x}")).collect();
    format!("[{}]\n", hex.join(" "))
}

fn marker_bytes(isa: &Isa) -> Vec<u8> {
    let mut bytes = isa.marker_flush.to_vec();
    bytes.extend_from_slice(isa.marker);
    bytes
}

/// The prefix lengths a case is probed at.
fn prefixes(isa: &Isa, case: &Case) -> impl Iterator<Item = usize> {
    (isa.unit..=case.bytes.len()).step_by(isa.unit)
}

/// The `llvm-mc` input for `cases`, and how many blocks it holds.
pub fn llvm_input(isa: &Isa, cases: &[Case]) -> (String, usize) {
    let marker = block(&marker_bytes(isa));
    let mut input = String::new();
    let mut blocks = 0;
    for case in cases {
        for k in prefixes(isa, case) {
            input.push_str(&block(&case.bytes[..k]));
            input.push_str(&marker);
            blocks += 1;
        }
    }
    (input, blocks)
}

/// The printed lines of `llvm-mc` output: no blank, directive or
/// comment-only lines.
pub fn llvm_lines(isa: &Isa, stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            !(line.is_empty()
                || line.starts_with(".text")
                || line.starts_with(".section")
                || isa.comments.iter().any(|c| line.starts_with(c)))
        })
        .map(str::to_string)
        .collect()
}

/// One block's instructions. LLVM's x86 printer puts some prefixes on a
/// line of their own (`lock`, then `addl ...`), which are joined to the
/// instruction after them; and it prints a prefix with no instruction after
/// it (`[0xf0]`, or `[0xf0 0x01]`, whose `01` is incomplete) as if it were
/// one, which is not an instruction, so a trailing lone prefix is dropped.
fn block_instructions(isa: &Isa, output: &[String]) -> Vec<String> {
    if !is_x86(isa) {
        return output.to_vec();
    }
    let mut instructions = Vec::new();
    let mut prefix = String::new();
    for line in output {
        if is_x86_prefix_line(line) {
            prefix.push_str(line);
            prefix.push(' ');
        } else {
            instructions.push(format!("{prefix}{line}"));
            prefix.clear();
        }
    }
    instructions
}

/// Split `lines` into each block's output at the marker (`marker` are the
/// marker's last three lines, preceded by `flush` lines to drop).
pub fn split_blocks(
    lines: &[String],
    marker: &[String],
    flush: usize,
    expected: usize,
) -> Result<Vec<Vec<String>>, String> {
    let close = marker.len() + flush;
    let mut blocks = Vec::with_capacity(expected);
    let mut current: Vec<String> = Vec::new();
    for line in lines {
        current.push(line.clone());
        if current.len() >= close && current[current.len() - marker.len()..] == *marker {
            current.truncate(current.len() - close);
            blocks.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() || blocks.len() != expected {
        return Err(format!(
            "llvm-mc output does not split into {expected} blocks at the marker: {} blocks, {} trailing lines",
            blocks.len(),
            current.len()
        ));
    }
    Ok(blocks)
}

/// Each case's answer from its blocks (in `llvm_input` order).
pub fn llvm_answers(isa: &Isa, cases: &[Case], blocks: &[Vec<String>]) -> Vec<Answer> {
    let mut next = blocks.iter();
    cases
        .iter()
        .map(|case| {
            let mut answer = Answer::Invalid;
            for k in prefixes(isa, case) {
                let output = block_instructions(isa, next.next().expect("one block per prefix"));
                if answer != Answer::Invalid || output.is_empty() {
                    continue;
                }
                answer = if output.len() == 1 {
                    valid_answer(isa, &output[0], k, |mnemonic, operand| {
                        llvm_target(isa, case.address, k, mnemonic, operand)
                    })
                } else {
                    Answer::Unknown(format!(
                        "llvm-mc: the shortest decodable prefix ({k} bytes) holds {} instructions",
                        output.len()
                    ))
                };
            }
            answer
        })
        .collect()
}

/// stderr lines `llvm-mc` writes for an input it decodes as asked: the two
/// per-encoding warnings, each followed by the input line and a caret line.
fn llvm_stderr_problem(stderr: &str) -> Option<String> {
    let known = [
        "warning: invalid instruction encoding",
        "warning: potentially undefined instruction encoding",
    ];
    stderr
        .lines()
        .find(|line| {
            (line.contains("error") || line.contains("warning") || line.contains("not a recognized"))
                && !known.iter().any(|k| line.contains(k))
                // The echoed input line of a warning is the block itself.
                && !line.trim_start().starts_with('[')
        })
        .map(str::to_string)
}

pub struct Tools {
    pub llvm_mc: PathBuf,
    pub objdump: PathBuf,
    pub scratch: PathBuf,
}

const LLVM_CHUNK: usize = 4000;
const OBJDUMP_CHUNK: usize = 8000;

/// Why an oracle run gave no output to read.
enum ToolError {
    /// Killed by a signal: something in the input, not the setup. The
    /// pinned versions do this: llvm-mc 18.1.3 segfaults on some x86-64
    /// byte strings, objdump 2.42 aborts on an assertion for some AArch64
    /// ones.
    Crashed(String),
    /// Anything else (an unknown triple or machine, a missing file): the
    /// setup, which fails the run.
    Failed(String),
}

/// The first line of a crash report, as the Unknown answer it becomes.
fn crash_answer(tool: &str, problem: &str) -> Answer {
    let first = problem
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or(problem);
    Answer::Unknown(format!("{tool} gave no answer: {first}"))
}

fn setup_error(error: ToolError) -> String {
    match error {
        ToolError::Crashed(problem) | ToolError::Failed(problem) => problem,
    }
}

fn run_llvm_mc(tools: &Tools, isa: &Isa, input: &str, tag: &str) -> Result<String, ToolError> {
    let path = tools.scratch.join(format!("{}-{tag}.txt", isa.name));
    std::fs::write(&path, input)
        .map_err(|e| ToolError::Failed(format!("write {}: {e}", path.display())))?;
    let output = Command::new(&tools.llvm_mc)
        .arg("--disassemble")
        .arg(format!("-triple={}", isa.llvm_triple))
        .args(isa.llvm_args)
        .arg(&path)
        .output()
        .map_err(|e| ToolError::Failed(format!("run {}: {e}", tools.llvm_mc.display())))?;
    let _ = std::fs::remove_file(&path);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let problem = format!(
        "llvm-mc ({}) exited with {}: {stderr}",
        isa.name, output.status
    );
    // No exit code: a signal ended it.
    if output.status.code().is_none() {
        return Err(ToolError::Crashed(problem));
    }
    // Exit status 1 means "an encoding was invalid", which is expected.
    if !matches!(output.status.code(), Some(0 | 1)) {
        return Err(ToolError::Failed(problem));
    }
    if let Some(problem) = llvm_stderr_problem(&stderr) {
        return Err(ToolError::Failed(format!(
            "llvm-mc ({}): {problem}",
            isa.name
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The marker's printed lines, from decoding it alone.
fn llvm_marker(tools: &Tools, isa: &Isa) -> Result<Vec<String>, String> {
    let stdout =
        run_llvm_mc(tools, isa, &block(&marker_bytes(isa)), "marker").map_err(setup_error)?;
    let lines = llvm_lines(isa, &stdout);
    if lines.len() != isa.marker_flush_count + 3 {
        return Err(format!(
            "llvm-mc ({}): the marker printed {} lines, not {}: {lines:?}",
            isa.name,
            lines.len(),
            isa.marker_flush_count + 3
        ));
    }
    Ok(lines[lines.len() - 3..].to_vec())
}

pub fn run_llvm(tools: &Tools, isa: &Isa, cases: &[Case]) -> Result<Vec<Answer>, String> {
    let marker = llvm_marker(tools, isa)?;
    let mut answers = Vec::with_capacity(cases.len());
    for (i, chunk) in cases.chunks(LLVM_CHUNK).enumerate() {
        llvm_chunk(tools, isa, &marker, chunk, &i.to_string(), &mut answers)?;
    }
    Ok(answers)
}

/// llvm-mc's answers for `chunk`. When llvm-mc crashes the chunk is halved
/// until the case that crashes it is alone; that case is Unknown (the
/// oracle gave no answer) and the rest are still answered.
fn llvm_chunk(
    tools: &Tools,
    isa: &Isa,
    marker: &[String],
    chunk: &[Case],
    tag: &str,
    answers: &mut Vec<Answer>,
) -> Result<(), String> {
    let (input, expected) = llvm_input(isa, chunk);
    // A case whose output swallows or reshapes the marker after it (seen
    // once in 100,000 Thumb cases) is the input's fault like a crash: the
    // chunk is halved around it. A format change that hits every case
    // fails the marker calibration, or the Unknown cap in the caller.
    let result = run_llvm_mc(tools, isa, &input, tag).and_then(|stdout| {
        let lines = llvm_lines(isa, &stdout);
        split_blocks(&lines, marker, isa.marker_flush_count, expected)
            .map_err(|e| ToolError::Crashed(format!("llvm-mc output out of step: {e}")))
    });
    match result {
        Ok(blocks) => {
            answers.extend(llvm_answers(isa, chunk, &blocks));
            Ok(())
        }
        Err(ToolError::Failed(problem)) => Err(problem),
        Err(ToolError::Crashed(problem)) if chunk.len() == 1 => {
            answers.push(crash_answer("llvm-mc", &problem));
            Ok(())
        }
        Err(ToolError::Crashed(_)) => {
            let (left, right) = chunk.split_at(chunk.len() / 2);
            llvm_chunk(tools, isa, marker, left, &format!("{tag}a"), answers)?;
            llvm_chunk(tools, isa, marker, right, &format!("{tag}b"), answers)
        }
    }
}

// ── objdump ─────────────────────────────────────────────────────────────────

/// The image for `cases`, which must sit in consecutive slots from the
/// first case's address, closed by the marker (so the last slot's case has
/// a next instruction to measure against).
pub fn objdump_image(isa: &Isa, cases: &[Case]) -> Vec<u8> {
    let mut image = Vec::with_capacity(cases.len() * isa.slot + isa.marker.len());
    for case in cases {
        let start = image.len();
        image.extend_from_slice(&case.bytes);
        while image.len() < start + isa.slot {
            image.extend_from_slice(isa.pad);
        }
        image.truncate(start + isa.slot);
    }
    image.extend_from_slice(isa.marker);
    image
}

/// Every instruction objdump printed: address and text (continuation lines,
/// which carry bytes but no text, are dropped).
pub fn objdump_lines(stdout: &str) -> BTreeMap<u64, String> {
    let mut lines = BTreeMap::new();
    for line in stdout.lines() {
        let Some((address, rest)) = line.split_once(":\t") else {
            continue;
        };
        let Ok(address) = u64::from_str_radix(address.trim(), 16) else {
            continue;
        };
        let Some((_bytes, text)) = rest.split_once('\t') else {
            continue;
        };
        let text = text.trim();
        if !text.is_empty() {
            lines.insert(address, text.to_string());
        }
    }
    lines
}

fn objdump_invalid(text: &str) -> bool {
    // `%?` is objdump's name for a register field no register answers to
    // (segment register 6 or 7, say): an encoding the CPU rejects.
    text.contains("(bad)")
        || text.contains("%?")
        || text.contains("<UNDEFINED>")
        || [
            ".byte", ".short", ".hword", ".word", ".long", ".inst", ".insn",
        ]
        .iter()
        .any(|directive| {
            text.strip_prefix(directive)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        })
}

pub fn objdump_answers(isa: &Isa, cases: &[Case], lines: &BTreeMap<u64, String>) -> Vec<Answer> {
    cases
        .iter()
        .map(|case| {
            let Some(first) = lines.get(&case.address) else {
                return Answer::Unknown("objdump: no instruction starts at the case".into());
            };
            // objdump prints a prefix the instruction does not use (a REX
            // before `cld`, `addr32` before `adc`) on a line of its own; to
            // the CPU it is part of the next instruction.
            let next_start = |after: u64| lines.range(after + 1..).next().map(|(&at, _)| at);
            let Some(mut end) = next_start(case.address) else {
                return Answer::Unknown("objdump: nothing printed after the case".into());
            };
            let mut text = first.clone();
            while is_x86(isa)
                && is_x86_prefix_line(strip_comment(isa, &text))
                && end - case.address < case.bytes.len() as u64
            {
                text = format!("{text} {}", lines[&end]);
                let Some(after) = next_start(end) else {
                    return Answer::Unknown("objdump: nothing printed after the case".into());
                };
                end = after;
            }
            let len = (end - case.address) as usize;
            if objdump_invalid(&text) || len > case.bytes.len() {
                return Answer::Invalid;
            }
            if is_x86(isa) && is_x86_prefix_line(strip_comment(isa, &text)) {
                return Answer::Unknown("objdump: a prefix printed on its own".into());
            }
            valid_answer(isa, &text, len, |_, operand| objdump_target(isa, operand))
        })
        .collect()
}

fn run_objdump_image(
    tools: &Tools,
    isa: &Isa,
    image: &[u8],
    base: u64,
    tag: &str,
) -> Result<String, ToolError> {
    let path = tools.scratch.join(format!("{}-{tag}.bin", isa.name));
    std::fs::write(&path, image)
        .map_err(|e| ToolError::Failed(format!("write {}: {e}", path.display())))?;
    let output = Command::new(&tools.objdump)
        .args(["-D", "-z", "-b", "binary", "-m", isa.objdump_machine])
        .args(isa.objdump_args)
        .arg(format!("--adjust-vma={base:#x}"))
        .arg(&path)
        .output()
        .map_err(|e| ToolError::Failed(format!("run {}: {e}", tools.objdump.display())))?;
    let _ = std::fs::remove_file(&path);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let problem = format!(
        "objdump ({}) exited with {}: {}",
        isa.name,
        output.status,
        stderr.trim()
    );
    // No exit code: a signal ended it.
    if output.status.code().is_none() {
        return Err(ToolError::Crashed(problem));
    }
    if !output.status.success() || !stderr.trim().is_empty() {
        return Err(ToolError::Failed(problem));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// objdump's answers for one run of consecutive slots. When objdump crashes
/// the run is halved until the case that crashes it is alone; that case is
/// Unknown (the oracle gave no answer) and the rest are still answered.
fn objdump_run(
    tools: &Tools,
    isa: &Isa,
    run: &[Case],
    tag: &str,
    answers: &mut Vec<Answer>,
) -> Result<(), String> {
    let image = objdump_image(isa, run);
    match run_objdump_image(tools, isa, &image, run[0].address, tag) {
        Ok(stdout) => {
            answers.extend(objdump_answers(isa, run, &objdump_lines(&stdout)));
            Ok(())
        }
        Err(ToolError::Failed(problem)) => Err(problem),
        Err(ToolError::Crashed(problem)) if run.len() == 1 => {
            answers.push(crash_answer("objdump", &problem));
            Ok(())
        }
        Err(ToolError::Crashed(_)) => {
            let (left, right) = run.split_at(run.len() / 2);
            objdump_run(tools, isa, left, &format!("{tag}a"), answers)?;
            objdump_run(tools, isa, right, &format!("{tag}b"), answers)
        }
    }
}

/// Runs of cases in consecutive slots, at most `OBJDUMP_CHUNK` long.
fn slot_runs<'a>(isa: &Isa, cases: &'a [Case]) -> Vec<&'a [Case]> {
    let mut runs = Vec::new();
    let mut start = 0;
    for i in 1..=cases.len() {
        let breaks = i == cases.len()
            || i - start >= OBJDUMP_CHUNK
            || cases[i].address != cases[i - 1].address + isa.slot as u64;
        if breaks {
            runs.push(&cases[start..i]);
            start = i;
        }
    }
    runs
}

pub fn run_objdump(tools: &Tools, isa: &Isa, cases: &[Case]) -> Result<Vec<Answer>, String> {
    let mut answers = Vec::with_capacity(cases.len());
    for (i, run) in slot_runs(isa, cases).into_iter().enumerate() {
        objdump_run(tools, isa, run, &i.to_string(), &mut answers)?;
    }
    Ok(answers)
}

/// `--version`'s first line, for the report.
pub fn version(tool: &Path) -> Result<String, String> {
    let output = Command::new(tool)
        .arg("--version")
        .output()
        .map_err(|e| format!("run {}: {e}", tool.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} --version exited with {}",
            tool.display(),
            output.status
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .lines()
        .map(str::trim)
        .find(|line| line.contains("version") || line.starts_with("GNU"))
        .unwrap_or_default()
        .to_string())
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0
//! Explicit concrete inputs for the repository replay fixture, plus bounded HIR export.

#[path = "replay/python.rs"]
mod python;

use anyhow::{Context, Result, bail, ensure};
use fission_dir::eval::{World, normalize, run_hir};
use fission_dir::{EmulatorHarness, PreHirHirPair, StubbedEnd, call_sites, decompile_one};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::Path;

const OBSERVED_BUFFER_LEN: usize = 3;
const INSTRUCTION_LIMIT: u64 = 10_000;

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [mode, path, rest @ ..] = args.as_slice() else {
        bail!(
            "usage: concrete_replay <observe|observe-batch|python> <binary> [function [input byte byte byte]]"
        );
    };
    let path = Path::new(path);
    let binary = LoadedBinary::from_file(path).context("load binary")?;
    let facts = FactStore::from_binary(&binary);
    match (mode.as_str(), rest) {
        ("observe-batch", []) => observe_batch(path, &binary, &facts),
        ("python", [name]) => {
            let function = find_function(&binary, name)?;
            let pair = decompile_one(&binary, &facts, function).context("decompile function")?;
            print!("{}", python::export(&pair.hir)?);
            Ok(())
        }
        ("observe", [name, input, a, b, c]) => {
            let function = find_function(&binary, name)?;
            let pair = decompile_one(&binary, &facts, function).context("decompile function")?;
            let flow = call_sites(&binary, function.address)?;
            let mut harness = EmulatorHarness::build(path, Some(INSTRUCTION_LIMIT))?;
            let initial = [a.parse()?, b.parse()?, c.parse()?];
            let payload = observe(
                function,
                &pair,
                &flow,
                &mut harness,
                input.parse()?,
                initial,
            )?;
            println!("{payload}");
            Ok(())
        }
        _ => bail!("invalid arguments for {mode}"),
    }
}

fn find_function<'a>(binary: &'a LoadedBinary, name: &str) -> Result<&'a FunctionInfo> {
    let matches = binary
        .inner()
        .functions
        .iter()
        .filter(|function| function.name == name)
        .collect::<Vec<_>>();
    let [function] = matches.as_slice() else {
        bail!("expected one exact symbol named {name}");
    };
    Ok(function)
}

fn observe_batch(path: &Path, binary: &LoadedBinary, facts: &FactStore) -> Result<()> {
    let mut harness = EmulatorHarness::build(path, Some(INSTRUCTION_LIMIT))?;
    let mut cache = BTreeMap::new();
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.context("read batch case")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts = trimmed.split_whitespace().collect::<Vec<_>>();
        let [name, input, a, b, c] = parts.as_slice() else {
            bail!("invalid observe-batch line: {trimmed}");
        };
        if !cache.contains_key(*name) {
            let function = find_function(binary, name)?;
            let pair = decompile_one(binary, facts, function).context("decompile function")?;
            let flow = call_sites(binary, function.address)?;
            cache.insert((*name).to_string(), (function, pair, flow));
        }
        let (function, pair, flow) = cache.get(*name).expect("inserted above");
        let initial = [a.parse()?, b.parse()?, c.parse()?];
        let payload = observe(function, pair, flow, &mut harness, input.parse()?, initial)?;
        println!("{payload}");
    }
    Ok(())
}

fn observe(
    function: &FunctionInfo,
    pair: &PreHirHirPair,
    flow: &fission_dir::MachineFlow,
    harness: &mut EmulatorHarness,
    input: u32,
    initial: [u8; OBSERVED_BUFFER_LEN],
) -> Result<serde_json::Value> {
    ensure!(
        flow.calls.is_empty() && flow.tail_jumps.is_empty(),
        "fixture functions must be leaf functions"
    );
    let scratch = harness.install_scratch(&initial)?;
    let args = match function.name.as_str() {
        "mix_word" => vec![u64::from(input)],
        "write_byte" | "narrowing_store" => vec![scratch, u64::from(input)],
        _ => bail!("no native fixture ABI for {}", function.name),
    };
    ensure!(
        pair.hir.params.len() == args.len(),
        "HIR parameter count differs from the fixture ABI"
    );
    let hir_args = args
        .iter()
        .zip(&pair.hir.params)
        .map(|(&arg, parameter)| normalize(arg as i64, &parameter.ty))
        .collect::<Vec<_>>();
    let image = initial
        .iter()
        .enumerate()
        .map(|(offset, &byte)| (scratch + offset as u64, byte))
        .collect::<Vec<_>>();
    let tree = run_hir(
        &pair.hir.body,
        &pair.hir.params,
        &pair.hir.locals,
        &hir_args,
        &World {
            image: &image,
            ..World::default()
        },
    )
    .context("evaluate printed HIR")?;
    ensure!(tree.calls.is_empty(), "unexpected call from HIR");
    let machine = harness.call_stubbed(function.address, &args, flow, &|_| 0)?;
    ensure!(machine.calls.is_empty(), "unexpected emulated call");
    ensure!(
        machine.undefined_frame_read.is_none(),
        "emulator read an uninitialized frame byte"
    );
    let StubbedEnd::Returned(returned) = machine.end else {
        bail!("emulator ended without a return: {:?}", machine.end);
    };
    let hir_return = tree.ret.context("HIR ended without a return")?;
    Ok(json!({
        "address": format!("{:#x}", function.address),
        "instruction_limit": INSTRUCTION_LIMIT,
        "emulator": observation(returned as u32, initial, scratch, machine.writes),
        "hir": observation(hir_return as u32, initial, scratch, tree.writes),
    }))
}

fn observation(
    result: u32,
    mut initial: [u8; OBSERVED_BUFFER_LEN],
    scratch: u64,
    writes: std::collections::BTreeMap<u64, u8>,
) -> serde_json::Value {
    let mut outside = Vec::new();
    for (address, value) in writes {
        let byte = address
            .checked_sub(scratch)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| initial.get_mut(offset));
        if let Some(byte) = byte {
            *byte = value;
        } else {
            outside.push((format!("{address:#x}"), value));
        }
    }
    json!({"return_value": result, "buffer": initial, "outside_writes": outside})
}

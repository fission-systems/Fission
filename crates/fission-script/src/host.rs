//! Register host bindings (`binary`, `emit`) on the Rhai [`Engine`].

use crate::api::binary;
use crate::error::ScriptError;
use crate::limits::ScriptLimits;
use crate::result::{ScriptFinding, ScriptMeta};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::{CallGraph, CallSiteRef, XrefIndex, build_xref_index};
use rhai::{Array, Dynamic, Engine, EvalAltResult, Map};
use std::sync::{Arc, Mutex};

struct StaticRelations {
    xrefs: XrefIndex,
    calls: CallGraph,
}

#[derive(Clone)]
pub struct BinaryHost {
    binary: Arc<LoadedBinary>,
    relations: Option<Arc<StaticRelations>>,
}

impl BinaryHost {
    pub fn new(binary: Arc<LoadedBinary>, build_relations: bool) -> Self {
        let relations = build_relations.then(|| {
            let xrefs = build_xref_index(&binary, true);
            let calls = CallGraph::build_from_binary_index(&binary, &xrefs, 0x40);
            Arc::new(StaticRelations { xrefs, calls })
        });
        Self { binary, relations }
    }

    fn static_relations(&self) -> Result<&StaticRelations, Box<EvalAltResult>> {
        self.relations.as_deref().ok_or_else(|| {
            Box::new(EvalAltResult::ErrorRuntime(
                Dynamic::from(
                    "static relation queries are disabled; enable ScriptOptions::static_relations or pass --relations",
                ),
                rhai::Position::NONE,
            ))
        })
    }

    pub fn path(&mut self) -> String {
        self.binary.path.clone()
    }

    pub fn format(&mut self) -> String {
        self.binary.format.clone()
    }

    pub fn image_base(&mut self) -> String {
        format!("0x{:x}", self.binary.image_base)
    }

    pub fn entry_point(&mut self) -> String {
        format!("0x{:x}", self.binary.entry_point)
    }

    pub fn read_bytes(&mut self, addr: i64, size: i64) -> rhai::Array {
        let size = (size.clamp(0, 64 * 1024)) as usize;
        let addr = addr as u64;
        let bytes: &[u8] = self
            .binary
            .view_bytes(addr, size)
            .or_else(|| {
                self.binary
                    .section_containing_for_execution(addr)
                    .and_then(|sec| self.binary.view_section_bytes(sec, addr, size))
            })
            .or_else(|| {
                if !self.binary.sections.is_empty() {
                    return None;
                }
                let offset = usize::try_from(addr).ok()?;
                let data = self.binary.data.as_slice();
                if offset < data.len() {
                    let take = size.min(data.len() - offset);
                    Some(&data[offset..offset + take])
                } else {
                    None
                }
            })
            .unwrap_or(&[]);
        bytes.iter().map(|&b| Dynamic::from(b as i64)).collect()
    }

    pub fn is_64bit(&mut self) -> bool {
        self.binary.is_64bit
    }

    pub fn functions(&mut self) -> rhai::Array {
        binary::functions_array(&self.binary)
    }

    pub fn imports(&mut self) -> rhai::Array {
        binary::imports_array(&self.binary)
    }

    pub fn exports(&mut self) -> rhai::Array {
        binary::exports_array(&self.binary)
    }

    pub fn sections(&mut self) -> rhai::Array {
        binary::sections_array(&self.binary)
    }

    pub fn strings_with_min_len(&mut self, min_len: i64) -> rhai::Array {
        let n = min_len.max(1) as usize;
        binary::strings_array(&self.binary, n)
    }

    pub fn strings_default(&mut self) -> rhai::Array {
        binary::strings_array(&self.binary, 4)
    }

    pub fn callers(&mut self, address: i64) -> Result<Array, Box<EvalAltResult>> {
        let relations = self.static_relations()?;
        Ok(call_edges_array(
            &self.binary,
            relations.calls.callers_of(address as u64),
        ))
    }

    pub fn callees(&mut self, address: i64) -> Result<Array, Box<EvalAltResult>> {
        let relations = self.static_relations()?;
        Ok(call_edges_array(
            &self.binary,
            relations.calls.callees_of(address as u64),
        ))
    }

    pub fn tail_callers(&mut self, address: i64) -> Result<Array, Box<EvalAltResult>> {
        let relations = self.static_relations()?;
        Ok(call_edges_array(
            &self.binary,
            relations.calls.tail_callers_of(address as u64),
        ))
    }

    pub fn tail_callees(&mut self, address: i64) -> Result<Array, Box<EvalAltResult>> {
        let relations = self.static_relations()?;
        Ok(call_edges_array(
            &self.binary,
            relations.calls.tail_callees_of(address as u64),
        ))
    }

    pub fn call_sites_to(&mut self, address: i64) -> Result<Array, Box<EvalAltResult>> {
        let relations = self.static_relations()?;
        Ok(call_sites_array(
            relations.calls.call_sites_to(address as u64),
        ))
    }

    pub fn xrefs_to(&mut self, address: i64) -> Result<Array, Box<EvalAltResult>> {
        let relations = self.static_relations()?;
        xrefs_array(relations.xrefs.refs_to_address(address as u64))
    }

    pub fn xrefs_from(&mut self, address: i64) -> Result<Array, Box<EvalAltResult>> {
        let relations = self.static_relations()?;
        xrefs_array(relations.xrefs.refs_from_address(address as u64))
    }
}

fn call_edges_array(binary: &LoadedBinary, edges: &[fission_static::analysis::CallEdge]) -> Array {
    edges
        .iter()
        .map(|edge| {
            let mut row = Map::new();
            row.insert(
                "address".into(),
                Dynamic::from(format!("0x{:x}", edge.addr)),
            );
            let name = binary
                .function_at_exact(edge.addr)
                .map(|function| function.display_name().into_owned())
                .unwrap_or_else(|| "-".to_string());
            row.insert("name".into(), Dynamic::from(name));
            row.insert(
                "count".into(),
                Dynamic::from(i64::try_from(edge.count).unwrap_or(i64::MAX)),
            );
            Dynamic::from_map(row)
        })
        .collect()
}

fn call_sites_array(sites: &[CallSiteRef]) -> Array {
    sites
        .iter()
        .map(|site| {
            let mut row = Map::new();
            row.insert("site".into(), Dynamic::from(format!("0x{:x}", site.site)));
            row.insert(
                "caller".into(),
                Dynamic::from(format!("0x{:x}", site.caller)),
            );
            Dynamic::from_map(row)
        })
        .collect()
}

fn xrefs_array(
    records: Vec<&fission_static::analysis::XrefRecord>,
) -> Result<Array, Box<EvalAltResult>> {
    records
        .into_iter()
        .map(|record| {
            serde_json::to_value(record)
                .map(json_value_to_dynamic)
                .map_err(|error| {
                    Box::new(EvalAltResult::ErrorRuntime(
                        Dynamic::from(format!("could not convert xref record: {error}")),
                        rhai::Position::NONE,
                    ))
                })
        })
        .collect()
}

fn json_value_to_dynamic(value: serde_json::Value) -> Dynamic {
    match value {
        serde_json::Value::Null => Dynamic::UNIT,
        serde_json::Value::Bool(value) => Dynamic::from(value),
        serde_json::Value::Number(value) => value
            .as_i64()
            .map(Dynamic::from)
            .or_else(|| value.as_u64().map(Dynamic::from))
            .or_else(|| value.as_f64().map(Dynamic::from))
            .unwrap_or(Dynamic::UNIT),
        serde_json::Value::String(value) => Dynamic::from(value),
        serde_json::Value::Array(values) => {
            Dynamic::from_array(values.into_iter().map(json_value_to_dynamic).collect())
        }
        serde_json::Value::Object(values) => {
            let mut map = Map::new();
            for (key, value) in values {
                map.insert(key.into(), json_value_to_dynamic(value));
            }
            Dynamic::from_map(map)
        }
    }
}

/// `hex(n)` -- the way every address in this tool is written.
///
/// Rhai has one integer type and prints it in decimal, so a script that
/// reports an address it read from the machine produced `5368713216` where
/// the rest of the tool says `0x140001040`.
pub fn register_helpers(engine: &mut Engine) {
    engine.register_fn("hex", |n: i64| format!("0x{:x}", n as u64));
    engine.register_fn("addr", parse_address_arg);
}

/// `addr(s)` -- the way back from [`hex`](register_helpers): `"0x401000"` or
/// `"4198400"` to the integer the machine functions take.
///
/// The static views (`binary.functions()`, `binary.sections()`,
/// `binary.image_base()`) write every address as a string, while
/// `machine.bp`/`read`/`pc` use integers, and Rhai does not coerce between
/// them. Anything that is not an address is an error: a lenient `0` would set
/// a breakpoint at address 0 and report success.
fn parse_address_arg(text: &str) -> Result<i64, Box<rhai::EvalAltResult>> {
    let trimmed = text.trim();
    let parsed = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => trimmed.parse::<u64>(),
    };
    parsed
        .map(|value| value as i64)
        .map_err(|_| format!("addr({text:?}): not an address (expected 0x... or decimal)").into())
}

pub fn register_binary(engine: &mut Engine) -> Result<(), ScriptError> {
    engine
        .register_type::<BinaryHost>()
        .register_fn("path", BinaryHost::path)
        .register_fn("format", BinaryHost::format)
        .register_fn("image_base", BinaryHost::image_base)
        .register_fn("entry_point", BinaryHost::entry_point)
        .register_fn("read_bytes", BinaryHost::read_bytes)
        .register_fn("is_64bit", BinaryHost::is_64bit)
        .register_fn("functions", BinaryHost::functions)
        .register_fn("imports", BinaryHost::imports)
        .register_fn("exports", BinaryHost::exports)
        .register_fn("sections", BinaryHost::sections)
        .register_fn("strings", BinaryHost::strings_default)
        .register_fn("strings", BinaryHost::strings_with_min_len)
        .register_fn("callers", BinaryHost::callers)
        .register_fn("callees", BinaryHost::callees)
        .register_fn("tail_callers", BinaryHost::tail_callers)
        .register_fn("tail_callees", BinaryHost::tail_callees)
        .register_fn("call_sites_to", BinaryHost::call_sites_to)
        .register_fn("xrefs_to", BinaryHost::xrefs_to)
        .register_fn("xrefs_from", BinaryHost::xrefs_from);

    Ok(())
}

pub(crate) fn dynamic_to_json_value(d: Dynamic) -> serde_json::Value {
    if d.is_unit() {
        return serde_json::Value::Null;
    }
    if let Some(v) = d.clone().try_cast::<bool>() {
        return serde_json::Value::Bool(v);
    }
    if let Some(v) = d.clone().try_cast::<i64>() {
        return serde_json::Value::Number(v.into());
    }
    if let Some(v) = d.clone().try_cast::<u64>() {
        return serde_json::Number::from(v).into();
    }
    if let Some(v) = d.clone().try_cast::<rhai::ImmutableString>() {
        return serde_json::Value::String(v.to_string());
    }
    if let Some(arr) = d.clone().try_cast::<rhai::Array>() {
        let vec: Vec<serde_json::Value> = arr.into_iter().map(dynamic_to_json_value).collect();
        return serde_json::Value::Array(vec);
    }
    if let Some(map) = d.clone().try_cast::<Map>() {
        let mut obj = serde_json::Map::new();
        for (k, v) in map {
            obj.insert(k.to_string(), dynamic_to_json_value(v));
        }
        return serde_json::Value::Object(obj);
    }
    serde_json::Value::String(d.to_string())
}

/// A named field's value as text.
///
/// These fields were read with `try_cast::<ImmutableString>()`, which drops
/// anything that is not already a string -- and Rhai has no unsigned integer
/// type, so every address a script gets from the machine is an `i64` and
/// `emit(#{ address: machine.pc() })` recorded no address at all. A value of
/// the wrong type is now converted, not discarded.
fn field_as_text(m: &Map, key: &str) -> Option<String> {
    let value = m.get(key)?;
    if value.is_unit() {
        return None;
    }
    if let Some(text) = value.clone().try_cast::<rhai::ImmutableString>() {
        return Some(text.to_string());
    }
    // An address is a number everywhere else in this tool's output, and
    // everywhere else it is written in hex.
    if key == "address" {
        if let Ok(n) = value.as_int() {
            return Some(format!("0x{:x}", n as u64));
        }
    }
    Some(value.to_string())
}

fn finding_from_map(m: &Map) -> ScriptFinding {
    let kind = field_as_text(m, "kind").unwrap_or_else(|| "finding".to_string());
    let message = field_as_text(m, "message");
    let severity = field_as_text(m, "severity");
    let address = field_as_text(m, "address");

    // Everything else the script passed. This used to read exactly the five
    // keys above and drop the rest without a word, so
    // `emit(#{ kind: "counts", functions: 12 })` recorded the kind and lost
    // the count -- and an author had no way to learn that the only place a
    // value survives is under `data`.
    //
    // The rule is one sentence: a key this does not name lands in `data`. An
    // explicit `data` that is itself a map is merged with them and wins on a
    // collision, since it is the more deliberate of the two; an explicit
    // `data` that is not a map keeps its own `data` key inside the result, so
    // nothing is lost either way.
    const NAMED: [&str; 5] = ["kind", "message", "severity", "address", "data"];
    let mut extra = serde_json::Map::new();
    for (key, value) in m.iter() {
        if NAMED.contains(&key.as_str()) {
            continue;
        }
        extra.insert(key.to_string(), dynamic_to_json_value(value.clone()));
    }

    let explicit = m.get("data").map(|d| dynamic_to_json_value(d.clone()));
    let data = match (explicit, extra.is_empty()) {
        (explicit, true) => explicit,
        (None, false) => Some(serde_json::Value::Object(extra)),
        (Some(serde_json::Value::Object(named)), false) => {
            for (key, value) in named {
                extra.insert(key, value);
            }
            Some(serde_json::Value::Object(extra))
        }
        (Some(other), false) => {
            extra.insert("data".to_string(), other);
            Some(serde_json::Value::Object(extra))
        }
    };

    ScriptFinding {
        kind,
        message,
        severity,
        address,
        data,
    }
}

fn single_finding_payload_bytes(finding: &ScriptFinding) -> usize {
    serde_json::to_string(finding)
        .map(|s| s.len())
        .unwrap_or(64)
}

pub fn register_emit(
    engine: &mut Engine,
    findings: Arc<Mutex<Vec<ScriptFinding>>>,
    limits: ScriptLimits,
    halted: Arc<Mutex<Option<String>>>,
) -> Result<(), ScriptError> {
    let payload_bytes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    engine.register_fn("emit", move |m: Map| {
        let stopped = halted.lock().map(|h| h.is_some()).unwrap_or(true);
        if stopped {
            return;
        }

        let finding = finding_from_map(&m);

        let mut fs = match findings.lock() {
            Ok(f) => f,
            Err(_) => return,
        };

        if fs.len() >= limits.max_findings {
            if let Ok(mut h) = halted.lock() {
                *h = Some("script exceeded max_findings limit".into());
            }
            return;
        }

        let finding_bytes = single_finding_payload_bytes(&finding);
        let needed = if fs.is_empty() {
            2 + finding_bytes
        } else {
            1 + finding_bytes
        };

        let current = payload_bytes.load(std::sync::atomic::Ordering::Relaxed);
        if current.saturating_add(needed) > limits.max_output_bytes {
            if let Ok(mut h) = halted.lock() {
                *h = Some("script exceeded max_output_bytes limit".into());
            }
            return;
        }

        payload_bytes.fetch_add(needed, std::sync::atomic::Ordering::Relaxed);
        fs.push(finding);
    });

    Ok(())
}

pub fn script_meta(path: impl Into<String>) -> ScriptMeta {
    ScriptMeta {
        path: path.into(),
        engine: "rhai".into(),
    }
}

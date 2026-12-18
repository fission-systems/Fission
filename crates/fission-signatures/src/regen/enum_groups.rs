//! Win32 enum-group table: which named group a constant belongs to, and which
//! API parameter carries that group.
//!
//! Port of the retired `scripts/win32_enum_groups.py`. The authority is
//! microsoft/win32metadata's `generation/WinSDK/enums.json` (MIT, Microsoft;
//! pinned at `d31cac6680cadbaf39045301128048baccec92d2`): each item gives a
//! group's members, whether it is a flag set, and which method parameters use
//! it. An item with `autoPopulate` has no member list of its own; it takes
//! every constant of a flat `{name: value}` table whose name starts with one of
//! the `|`-separated prefixes of its `filter`. That table comes from
//! `repack_signatures gdt-enums` (a Ghidra `.gdt` archive's enum constants).
//!
//! Python semantics kept exactly:
//! - `parse_value`: a JSON integer passes through (`true` is 1, as `bool` is an
//!   `int` in Python); a string is trimmed, loses trailing `uUlL`, and is read
//!   as base 16 if it then starts with `0x`, else base 10, with Python
//!   `int()`'s sign, `_` separators and surrounding whitespace. Unicode digits
//!   are not accepted (Python would). A float or anything else is no value.
//! - A repeated group `name` replaces the entry but keeps its original
//!   position; its uses are queued again.
//! - The `method -> {parameter: group}` index walks groups in insertion order,
//!   so a later group wins a shared slot.
//!
//! Values are `i128`; JSON output holds `i64`/`u64`, so a member beyond them
//! fails loudly instead of being written wrong. A JSON integer literal beyond
//! `u64` in the input is read by `serde_json` as a float and so is no value;
//! the pinned input has none.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Number, Value};

use super::py_json;

/// The flat `{name: value}` table `autoPopulate` groups draw from.
pub type Constants = BTreeMap<String, i128>;

/// Groups whose membership is documented, used to catch a silently empty build.
const KNOWN_MEMBERS: &[(&str, &[(&str, i128)])] = &[
    (
        "PAGE_PROTECTION_FLAGS",
        &[("PAGE_NOACCESS", 0x01), ("PAGE_EXECUTE_READWRITE", 0x40)],
    ),
    (
        "FILE_SHARE_MODE",
        &[("FILE_SHARE_READ", 0x01), ("FILE_SHARE_WRITE", 0x02)],
    ),
    (
        "WIN32_ERROR",
        &[("ERROR_SUCCESS", 0), ("ERROR_ACCESS_DENIED", 5)],
    ),
];

type Uses = BTreeMap<String, BTreeMap<String, String>>;

struct Group {
    name: String,
    flags: bool,
    members: BTreeMap<String, i128>,
}

/// The finished table: groups in insertion order and the method index.
pub struct Table {
    groups: Vec<Group>,
    uses: Uses,
}

/// Python truthiness of a JSON value.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

fn str_of<'a>(v: Option<&'a Value>, what: &str) -> Result<&'a str, String> {
    match v {
        Some(Value::String(s)) => Ok(s),
        other => Err(format!("{what} is not a string: {other:?}")),
    }
}

/// Python `int(text, base)` for `base` 10 or 16: `Ok(None)` is a `ValueError`,
/// `Err` is a value beyond `i128`.
fn py_int(text: &str, base: u32) -> Result<Option<i128>, String> {
    let t = text.trim();
    let (negative, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let mut t = t;
    let mut prefixed = false;
    if base == 16 && t.len() >= 2 && t[..2].eq_ignore_ascii_case("0x") {
        t = &t[2..];
        prefixed = true;
    }
    if prefixed {
        t = t.strip_prefix('_').unwrap_or(t);
    }
    if t.is_empty() || t.ends_with('_') || t.contains("__") || t.starts_with('_') {
        return Ok(None);
    }
    let mut value: i128 = 0;
    for c in t.chars().filter(|c| *c != '_') {
        let Some(d) = c.to_digit(base) else {
            return Ok(None);
        };
        value = value
            .checked_mul(base as i128)
            .and_then(|v| v.checked_add(d as i128))
            .ok_or_else(|| format!("value {text:?} does not fit in 128 bits"))?;
    }
    Ok(Some(if negative { -value } else { value }))
}

/// The script's `parse_value`.
pub fn parse_value(raw: &Value) -> Result<Option<i128>, String> {
    match raw {
        Value::Bool(b) => Ok(Some(*b as i128)),
        Value::Number(n) => Ok(n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))),
        Value::String(s) => {
            let text = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
            if text.to_lowercase().starts_with("0x") {
                py_int(text, 16)
            } else {
                py_int(text, 10)
            }
        }
        _ => Ok(None),
    }
}

/// The `--constants` file: `{name: int(value)}`.
pub fn parse_constants(text: &str) -> Result<Constants, String> {
    let Value::Object(map) = serde_json::from_str(text).map_err(|e| format!("constants: {e}"))?
    else {
        return Err("constants: not a JSON object".to_owned());
    };
    map.into_iter()
        .map(|(k, v)| {
            let n = match &v {
                Value::Bool(b) => Some(*b as i128),
                Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
                    (Some(i), _, _) => Some(i as i128),
                    (_, Some(u), _) => Some(u as i128),
                    (_, _, Some(f)) if f.is_finite() => Some(f.trunc() as i128),
                    _ => None,
                },
                Value::String(s) => py_int(s, 10)?,
                _ => None,
            };
            n.map(|n| (k.clone(), n))
                .ok_or_else(|| format!("constants: {k}: not an integer: {v}"))
        })
        .collect()
}

/// An item's `uses` array (`item.get("uses") or []`).
fn uses_of(item: &Value) -> &[Value] {
    match item.get("uses") {
        Some(Value::Array(a)) => a,
        _ => &[],
    }
}

/// Build the table from the parsed `enums.json` and the flat constants.
pub fn build(metadata: &Value, constants: &Constants) -> Result<Table, String> {
    let items = metadata
        .get("items")
        .and_then(Value::as_array)
        .ok_or("enums.json has no `items` array")?;

    let mut groups: Vec<Group> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    // `addUsesTo` items carry no name of their own; they attach uses to another
    // group, so their uses are collected and merged after the named pass.
    let mut pending: Vec<(String, &[Value])> = Vec::new();
    for item in items {
        if !truthy(item.get("name")) {
            if truthy(item.get("addUsesTo")) {
                let target = str_of(item.get("addUsesTo"), "addUsesTo")?;
                pending.push((target.to_owned(), uses_of(item)));
            }
            continue;
        }
        let name = str_of(item.get("name"), "name")?;

        let mut members: BTreeMap<String, i128> = BTreeMap::new();
        if let Some(Value::Array(list)) = item.get("members") {
            for member in list {
                let value = parse_value(member.get("value").unwrap_or(&Value::Null))?;
                if let (Some(value), true) = (value, truthy(member.get("name"))) {
                    members.insert(str_of(member.get("name"), "member name")?.to_owned(), value);
                }
            }
        }

        if let Some(auto) = item.get("autoPopulate")
            && truthy(Some(auto))
            && truthy(auto.get("filter"))
        {
            let prefixes: Vec<&str> = str_of(auto.get("filter"), "filter")?
                .split('|')
                .filter(|p| !p.is_empty())
                .collect();
            for (const_name, value) in constants {
                if prefixes.iter().any(|p| const_name.starts_with(p)) {
                    members.entry(const_name.clone()).or_insert(*value);
                }
            }
        }

        if members.is_empty() {
            continue;
        }

        let group = Group {
            name: name.to_owned(),
            flags: truthy(item.get("flags")),
            members,
        };
        match index.get(name) {
            Some(&at) => groups[at] = group,
            None => {
                index.insert(name.to_owned(), groups.len());
                groups.push(group);
            }
        }
        pending.push((name.to_owned(), uses_of(item)));
    }

    // Per-group `method -> {parameter: group}`, filled from the queued uses.
    let mut per_group: Vec<Uses> = vec![Uses::new(); groups.len()];
    for (target, uses) in pending {
        let Some(&at) = index.get(&target) else {
            continue;
        };
        for use_ in uses {
            let (method, parameter) = (use_.get("method"), use_.get("parameter"));
            if truthy(method) && truthy(parameter) {
                per_group[at]
                    .entry(str_of(method, "method")?.to_owned())
                    .or_default()
                    .insert(str_of(parameter, "parameter")?.to_owned(), target.clone());
            }
        }
    }

    // One method -> {parameter: group} index; callers look up by call target.
    let mut uses = Uses::new();
    for group_uses in per_group {
        for (method, params) in group_uses {
            uses.entry(method).or_default().extend(params);
        }
    }
    Ok(Table { groups, uses })
}

fn number(v: i128) -> Result<Value, String> {
    if let Ok(i) = i64::try_from(v) {
        Ok(Value::Number(Number::from(i)))
    } else if let Ok(u) = u64::try_from(v) {
        Ok(Value::Number(Number::from(u)))
    } else {
        Err(format!("member value {v} does not fit in 64 bits"))
    }
}

impl Table {
    /// The group count, the flag-set count, the member count and the number of
    /// methods with parameter mappings.
    pub fn summary(&self) -> (usize, usize, usize, usize) {
        (
            self.groups.len(),
            self.groups.iter().filter(|g| g.flags).count(),
            self.groups.iter().map(|g| g.members.len()).sum(),
            self.uses.len(),
        )
    }

    /// `{"groups": {name: {flags, members}}, "uses": {method: {param: group}}}`.
    pub fn to_value(&self) -> Result<Value, String> {
        let mut groups = Map::new();
        for g in &self.groups {
            let mut members = Map::new();
            for (k, v) in &g.members {
                members.insert(k.clone(), number(*v)?);
            }
            let mut obj = Map::new();
            obj.insert("flags".to_owned(), Value::Bool(g.flags));
            obj.insert("members".to_owned(), Value::Object(members));
            groups.insert(g.name.clone(), Value::Object(obj));
        }
        let mut uses = Map::new();
        for (method, params) in &self.uses {
            let params = params
                .iter()
                .map(|(p, g)| (p.clone(), Value::String(g.clone())))
                .collect();
            uses.insert(method.clone(), Value::Object(params));
        }
        let mut root = Map::new();
        root.insert("groups".to_owned(), Value::Object(groups));
        root.insert("uses".to_owned(), Value::Object(uses));
        Ok(Value::Object(root))
    }

    /// `json.dump(table, indent=1, sort_keys=True)`: no trailing newline.
    pub fn render(&self) -> Result<String, String> {
        Ok(py_json::to_string(&self.to_value()?, Some(1), true))
    }

    fn group(&self, name: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.name == name)
    }
}

/// Python's `f"{n:#x}"`.
fn hex(n: i128) -> String {
    if n < 0 {
        format!("-{:#x}", -n)
    } else {
        format!("{n:#x}")
    }
}

/// The script's `self_test`: the failure count and its stderr lines.
pub fn self_test(table: &Table) -> (usize, Vec<String>) {
    let mut failures = 0;
    let mut lines = Vec::new();
    for (group_name, members) in KNOWN_MEMBERS {
        let Some(group) = table.group(group_name) else {
            lines.push(format!("  {group_name:26} GROUP ABSENT"));
            failures += 1;
            continue;
        };
        for (member, expected) in *members {
            let label = format!("{group_name}.{member:26}");
            match group.members.get(*member) {
                None => {
                    lines.push(format!("  {label} ABSENT"));
                    failures += 1;
                }
                Some(got) if (got & 0xFFFF_FFFF) != (expected & 0xFFFF_FFFF) => {
                    lines.push(format!("  {label} {} != {}", hex(*got), hex(*expected)));
                    failures += 1;
                }
                Some(got) => lines.push(format!("  {label} {} ok", hex(*got))),
            }
        }
    }
    // A parameter mapping is the other half; without it nothing can be resolved.
    let mapped = table
        .uses
        .get("VirtualAlloc")
        .and_then(|m| m.get("flProtect"))
        .map(String::as_str);
    if mapped == Some("PAGE_PROTECTION_FLAGS") {
        lines.push("  VirtualAlloc.flProtect -> PAGE_PROTECTION_FLAGS ok".to_owned());
    } else {
        lines.push("  VirtualAlloc.flProtect mapping ABSENT".to_owned());
        failures += 1;
    }
    (failures, lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn consts(pairs: &[(&str, i128)]) -> Constants {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    fn built(items: Value, c: &[(&str, i128)]) -> Value {
        build(&json!({ "items": items }), &consts(c))
            .unwrap()
            .to_value()
            .unwrap()
    }

    #[test]
    fn parse_value_int_passthrough_and_bool_is_int() {
        assert_eq!(parse_value(&json!(7)).unwrap(), Some(7));
        assert_eq!(
            parse_value(&json!(-2147483650i64)).unwrap(),
            Some(-2147483650)
        );
        assert_eq!(
            parse_value(&json!(9223372036854775808u64)).unwrap(),
            Some(9223372036854775808)
        );
        assert_eq!(parse_value(&json!(true)).unwrap(), Some(1));
        assert_eq!(parse_value(&json!(false)).unwrap(), Some(0));
        assert_eq!(parse_value(&json!(1.5)).unwrap(), None);
        assert_eq!(parse_value(&json!(null)).unwrap(), None);
    }

    #[test]
    fn parse_value_strings() {
        let p = |s: &str| parse_value(&json!(s)).unwrap();
        assert_eq!(p("0x40"), Some(0x40));
        assert_eq!(p("0X40"), Some(0x40));
        assert_eq!(p("  0x40UL "), Some(0x40));
        assert_eq!(p("0xFFFFFFFFu"), Some(0xFFFF_FFFF));
        assert_eq!(p("12l"), Some(12));
        assert_eq!(p("-5"), Some(-5));
        assert_eq!(p("+5"), Some(5));
        assert_eq!(p("1_000"), Some(1000));
        assert_eq!(p("0x_ff"), Some(255));
        assert_eq!(p("-0x10"), None); // base 10 after a sign: Python raises
        assert_eq!(p("1__0"), None);
        assert_eq!(p("_1"), None);
        assert_eq!(p("abc"), None);
        assert_eq!(p(""), None);
        assert_eq!(p("0x"), None);
    }

    #[test]
    fn parse_value_beyond_i128_is_an_error() {
        let big = json!("0x1ffffffffffffffffffffffffffffffff");
        assert!(parse_value(&big).is_err());
    }

    #[test]
    fn members_skip_unparsable_and_nameless() {
        let v = built(
            json!([{ "name": "G", "members": [
                {"name": "A", "value": "0x1"},
                {"name": "B", "value": "nope"},
                {"value": 3},
                {"name": "", "value": 4},
                {"name": "C", "value": 2}
            ]}]),
            &[],
        );
        assert_eq!(v["groups"]["G"]["members"], json!({"A": 1, "C": 2}));
    }

    #[test]
    fn a_repeated_member_name_takes_the_last_value() {
        let v = built(
            json!([{ "name": "G", "members": [
                {"name": "A", "value": 1}, {"name": "A", "value": 2}
            ]}]),
            &[],
        );
        assert_eq!(v["groups"]["G"]["members"], json!({"A": 2}));
    }

    #[test]
    fn auto_populate_filters_by_prefix_and_never_overrides() {
        let v = built(
            json!([{ "name": "G",
                "members": [{"name": "PAGE_A", "value": 1}],
                "autoPopulate": {"filter": "PAGE_|MEM_"} }]),
            &[("PAGE_A", 99), ("PAGE_B", 2), ("MEM_C", 3), ("OTHER", 4)],
        );
        assert_eq!(
            v["groups"]["G"]["members"],
            json!({"PAGE_A": 1, "PAGE_B": 2, "MEM_C": 3})
        );
    }

    #[test]
    fn empty_prefixes_are_dropped_and_none_left_matches_nothing() {
        let v = built(
            json!([
                { "name": "G", "members": [{"name": "X", "value": 1}],
                  "autoPopulate": {"filter": "|A_|"} },
                { "name": "H", "members": [{"name": "Y", "value": 1}],
                  "autoPopulate": {"filter": "|"} }
            ]),
            &[("A_1", 5), ("B_1", 6)],
        );
        assert_eq!(v["groups"]["G"]["members"], json!({"X": 1, "A_1": 5}));
        assert_eq!(v["groups"]["H"]["members"], json!({"Y": 1}));
    }

    #[test]
    fn a_group_without_members_is_dropped_with_its_uses() {
        let v = built(
            json!([{ "name": "G", "uses": [{"method": "M", "parameter": "p"}] }]),
            &[],
        );
        assert_eq!(v, json!({"groups": {}, "uses": {}}));
    }

    #[test]
    fn flags_follow_python_truthiness() {
        let v = built(
            json!([
                {"name": "A", "flags": true,  "members": [{"name": "x", "value": 1}]},
                {"name": "B", "flags": 0,     "members": [{"name": "x", "value": 1}]},
                {"name": "C", "flags": "yes", "members": [{"name": "x", "value": 1}]},
                {"name": "D",                 "members": [{"name": "x", "value": 1}]}
            ]),
            &[],
        );
        assert_eq!(v["groups"]["A"]["flags"], json!(true));
        assert_eq!(v["groups"]["B"]["flags"], json!(false));
        assert_eq!(v["groups"]["C"]["flags"], json!(true));
        assert_eq!(v["groups"]["D"]["flags"], json!(false));
    }

    #[test]
    fn add_uses_to_attaches_to_a_group_seen_later() {
        let v = built(
            json!([
                {"addUsesTo": "G", "uses": [{"method": "M", "parameter": "p"}]},
                {"addUsesTo": "Missing", "uses": [{"method": "N", "parameter": "q"}]},
                {"name": "G", "members": [{"name": "x", "value": 1}]}
            ]),
            &[],
        );
        assert_eq!(v["uses"], json!({"M": {"p": "G"}}));
    }

    #[test]
    fn uses_need_both_method_and_parameter() {
        let v = built(
            json!([{"name": "G", "members": [{"name": "x", "value": 1}],
                "uses": [{"method": "M"}, {"parameter": "p"},
                         {"method": "", "parameter": "p"},
                         {"method": "M", "parameter": "ok"}]}]),
            &[],
        );
        assert_eq!(v["uses"], json!({"M": {"ok": "G"}}));
    }

    #[test]
    fn later_groups_win_a_shared_method_parameter() {
        let v = built(
            json!([
                {"name": "A", "members": [{"name": "x", "value": 1}],
                 "uses": [{"method": "M", "parameter": "p"}, {"method": "M", "parameter": "q"}]},
                {"name": "B", "members": [{"name": "y", "value": 1}],
                 "uses": [{"method": "M", "parameter": "p"}]}
            ]),
            &[],
        );
        assert_eq!(v["uses"], json!({"M": {"p": "B", "q": "A"}}));
    }

    #[test]
    fn a_repeated_group_name_replaces_the_group_but_keeps_its_position() {
        // Python dict: A is replaced in place, so A still precedes B and a
        // use both define for the same slot goes to whichever iterates last.
        let v = built(
            json!([
                {"name": "A", "flags": true, "members": [{"name": "old", "value": 1}],
                 "uses": [{"method": "M", "parameter": "p"}]},
                {"name": "B", "members": [{"name": "b", "value": 1}],
                 "uses": [{"method": "M", "parameter": "p"}]},
                {"name": "A", "members": [{"name": "new", "value": 2}],
                 "uses": [{"method": "M", "parameter": "p"}]}
            ]),
            &[],
        );
        assert_eq!(v["groups"]["A"]["members"], json!({"new": 2}));
        assert_eq!(v["groups"]["A"]["flags"], json!(false));
        // A (first position) then B: B wins the slot.
        assert_eq!(v["uses"], json!({"M": {"p": "B"}}));
    }

    #[test]
    fn a_repeated_name_whose_second_entry_is_empty_keeps_the_first() {
        let v = built(
            json!([
                {"name": "A", "members": [{"name": "m", "value": 1}]},
                {"name": "A"}
            ]),
            &[],
        );
        assert_eq!(v["groups"]["A"]["members"], json!({"m": 1}));
    }

    #[test]
    fn output_is_python_indent_one_sorted_without_trailing_newline() {
        let t = build(
            &json!({"items": [{"name": "G", "flags": true,
                "members": [{"name": "b", "value": 2}, {"name": "a", "value": 18446744073709551615u64}],
                "uses": [{"method": "M", "parameter": "p"}]}]}),
            &Constants::new(),
        )
        .unwrap();
        assert_eq!(
            t.render().unwrap(),
            "{\n \"groups\": {\n  \"G\": {\n   \"flags\": true,\n   \"members\": {\n    \"a\": 18446744073709551615,\n    \"b\": 2\n   }\n  }\n },\n \"uses\": {\n  \"M\": {\n   \"p\": \"G\"\n  }\n }\n}"
        );
    }

    #[test]
    fn a_value_beyond_u64_is_rejected_when_rendering() {
        let t = build(
            &json!({"items": [{"name": "G", "members": [{"name": "a", "value": "0x1ffffffffffffffff"}]}]}),
            &Constants::new(),
        )
        .unwrap();
        assert!(t.render().is_err());
    }

    fn passing_items() -> Value {
        json!({"items": [
            {"name": "PAGE_PROTECTION_FLAGS", "flags": true, "members": [
                {"name": "PAGE_NOACCESS", "value": "0x1"},
                {"name": "PAGE_EXECUTE_READWRITE", "value": "0x40"}],
             "uses": [{"method": "VirtualAlloc", "parameter": "flProtect"}]},
            {"name": "FILE_SHARE_MODE", "members": [
                {"name": "FILE_SHARE_READ", "value": 1},
                {"name": "FILE_SHARE_WRITE", "value": 2}]},
            {"name": "WIN32_ERROR", "members": [
                {"name": "ERROR_SUCCESS", "value": 0},
                {"name": "ERROR_ACCESS_DENIED", "value": 5}]}
        ]})
    }

    #[test]
    fn self_test_passes_on_the_documented_members() {
        let t = build(&passing_items(), &Constants::new()).unwrap();
        let (failures, lines) = self_test(&t);
        assert_eq!(failures, 0, "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("PAGE_NOACCESS") && l.ends_with("0x1 ok"))
        );
    }

    #[test]
    fn self_test_flags_absent_groups_members_wrong_values_and_mapping() {
        // An empty table: 3 absent groups and an absent mapping.
        let t = build(&json!({"items": []}), &Constants::new()).unwrap();
        assert_eq!(self_test(&t).0, 4);

        // A wrong value, a missing member and a missing mapping.
        let mut items = passing_items();
        items["items"][0]["members"][1]["value"] = json!("0x41");
        items["items"][1]["members"].as_array_mut().unwrap().pop();
        items["items"][0]["uses"] = json!([]);
        let t = build(&items, &Constants::new()).unwrap();
        assert_eq!(self_test(&t).0, 3);
    }

    #[test]
    fn self_test_compares_the_low_32_bits() {
        let mut items = passing_items();
        items["items"][2]["members"][1]["value"] = json!(0x1_0000_0005u64);
        let t = build(&items, &Constants::new()).unwrap();
        assert_eq!(self_test(&t).0, 0);
    }

    #[test]
    fn constants_accept_ints_and_reject_the_rest() {
        let c =
            parse_constants(r#"{"A": 1, "B": -2, "C": 18446744073709551615, "D": 2.0}"#).unwrap();
        assert_eq!(c["A"], 1);
        assert_eq!(c["B"], -2);
        assert_eq!(c["C"], 18446744073709551615);
        assert_eq!(c["D"], 2);
        assert!(parse_constants(r#"{"A": "x"}"#).is_err());
        assert!(parse_constants("[1]").is_err());
    }
}

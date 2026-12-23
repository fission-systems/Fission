//! Workspace inspection and deterministic catalog generation:
//! `deps`, `stats`, `audit` and `codegen workspace-catalog`.
//!
//! The graph is built from `cargo metadata --no-deps` (workspace member ids and
//! local dependency paths, never names alone). Output is deterministic: objects
//! list their keys in sorted order and every collection is sorted.

use crate::json::{self, Json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const CATALOG: &str = "docs/WORKSPACE_CATALOG.md";

const USAGE: &str = "usage: cargo xtask deps [-p PACKAGE]
       cargo xtask stats
       cargo xtask audit [--strict]
       cargo xtask codegen workspace-catalog [--check]";

#[derive(Clone, Debug, PartialEq)]
struct Member {
    path: String,
    version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Edge {
    from: String,
    to: String,
    kind: String,
    target: Option<String>,
    rename: Option<String>,
    optional: bool,
}

type Members = BTreeMap<String, Member>;

#[derive(Debug, PartialEq)]
enum Task {
    Deps(Option<String>),
    Stats,
    Audit { strict: bool },
    Catalog { check: bool },
}

fn parse_args(command: &str, args: &[String]) -> Result<Task, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match (command, args.as_slice()) {
        ("deps", []) => Ok(Task::Deps(None)),
        ("deps", ["-p" | "--package", package]) => Ok(Task::Deps(Some((*package).into()))),
        ("deps", [one]) if one.starts_with("--package=") => {
            Ok(Task::Deps(Some(one["--package=".len()..].into())))
        }
        ("stats", []) => Ok(Task::Stats),
        ("audit", []) => Ok(Task::Audit { strict: false }),
        ("audit", ["--strict"]) => Ok(Task::Audit { strict: true }),
        ("codegen", ["workspace-catalog"]) => Ok(Task::Catalog { check: false }),
        ("codegen", ["workspace-catalog", "--check"]) => Ok(Task::Catalog { check: true }),
        _ => Err(format!("cannot parse arguments of {command}: {args:?}")),
    }
}

/// The checkout this xtask was built from, not the caller's directory.
fn root() -> Result<PathBuf, String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .ok_or_else(|| "xtask has no parent directory".to_string())?
        .canonicalize()
        .map_err(|error| format!("checkout root: {error}"))
}

/// `Path.resolve()`: canonical when the path exists, otherwise unchanged.
fn resolve(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn metadata(root: &Path) -> Result<Json, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .output()
        .map_err(|error| format!("cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8(output.stdout).map_err(|_| "cargo metadata is not UTF-8")?;
    json::parse(&text)
}

fn text<'a>(value: &'a Json, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| format!("metadata is missing {key:?}"))
}

fn optional_text(value: &Json, key: &str) -> Option<String> {
    value.get(key).and_then(Json::as_str).map(str::to_string)
}

fn list<'a>(value: &'a Json, key: &str) -> Result<&'a [Json], String> {
    value
        .get(key)
        .and_then(Json::as_array)
        .ok_or_else(|| format!("metadata is missing {key:?}"))
}

type Packages<'a> = BTreeMap<String, &'a Json>;
type Directories = BTreeMap<PathBuf, String>;

/// The `packages` entries whose id is a workspace member, by name.
fn workspace_packages(data: &Json) -> Result<Packages<'_>, String> {
    let ids: BTreeSet<&str> = list(data, "workspace_members")?
        .iter()
        .filter_map(Json::as_str)
        .collect();
    let mut packages = Packages::new();
    for package in list(data, "packages")? {
        let member = ids.contains(text(package, "id")?);
        if member {
            packages.insert(text(package, "name")?.to_string(), package);
        }
    }
    if packages.len() != ids.len() {
        return Err("workspace member identities are missing or ambiguous".into());
    }
    Ok(packages)
}

/// A member's directory, resolved, and its row in the catalog.
fn member_of(name: &str, package: &Json, root: &Path) -> Result<(PathBuf, Member), String> {
    let directory = resolve(Path::new(text(package, "manifest_path")?))
        .parent()
        .ok_or("manifest has no directory")?
        .to_path_buf();
    let relative = directory
        .strip_prefix(root)
        .map_err(|_| format!("{name} is outside the checkout"))?;
    let path = relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    let version = text(package, "version")?.to_string();
    Ok((directory, Member { path, version }))
}

/// The edges from one package to other workspace members, by local path.
fn package_edges(
    name: &str,
    package: &Json,
    directories: &Directories,
) -> Result<Vec<Edge>, String> {
    let edge = |dependency: &Json| {
        let path = dependency.get("path").and_then(Json::as_str)?;
        let to = directories.get(&resolve(Path::new(path)))?;
        Some(Edge {
            from: name.to_string(),
            to: to.clone(),
            kind: optional_text(dependency, "kind").unwrap_or_else(|| "normal".into()),
            target: optional_text(dependency, "target"),
            rename: optional_text(dependency, "rename"),
            optional: matches!(dependency.get("optional"), Some(Json::Bool(true))),
        })
    };
    Ok(list(package, "dependencies")?
        .iter()
        .filter_map(edge)
        .collect())
}

/// Workspace members and the path dependencies between them.
fn graph(data: &Json, root: &Path) -> Result<(Members, Vec<Edge>), String> {
    let packages = workspace_packages(data)?;
    let mut directories = Directories::new();
    let mut members = Members::new();
    for (name, package) in &packages {
        let (directory, member) = member_of(name, package, root)?;
        members.insert(name.clone(), member);
        directories.insert(directory, name.clone());
    }
    let mut edges = Vec::new();
    for (name, package) in &packages {
        edges.extend(package_edges(name, package, &directories)?);
    }
    edges.sort_by_key(|e| {
        (
            e.from.clone(),
            e.to.clone(),
            e.kind.clone(),
            e.target.clone().unwrap_or_default(),
            e.rename.clone().unwrap_or_default(),
            e.optional,
        )
    });
    Ok((members, edges))
}

fn adjacency(edges: &[Edge], reverse: bool) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut adjacent: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for edge in edges {
        let (a, b) = match reverse {
            true => (&edge.to, &edge.from),
            false => (&edge.from, &edge.to),
        };
        adjacent.entry(a).or_default().insert(b);
    }
    adjacent
}

/// Every package reachable from `start` (excluding it), following edges in
/// either direction. Cycles are legitimate (dev dependencies).
fn closure(start: &str, edges: &[Edge], reverse: bool) -> Vec<String> {
    let adjacent = adjacency(edges, reverse);
    let mut seen = BTreeSet::from([start]);
    let mut pending = vec![start];
    while let Some(package) = pending.pop() {
        let neighbors = adjacent.get(package).into_iter().flatten();
        let fresh: Vec<&str> = neighbors.copied().filter(|n| seen.insert(n)).collect();
        pending.extend(fresh);
    }
    seen.remove(start);
    seen.into_iter().map(str::to_string).collect()
}

fn edge_json(edge: &Edge) -> Json {
    // Keys in sorted order: the report is canonical JSON.
    Json::object()
        .field("from", edge.from.as_str())
        .field("kind", edge.kind.as_str())
        .field("optional", edge.optional)
        .field("rename", edge.rename.clone())
        .field("target", edge.target.clone())
        .field("to", edge.to.as_str())
}

fn dependencies(members: &Members, edges: &[Edge], package: Option<&str>) -> Result<Json, String> {
    if let Some(name) = package.filter(|name| !members.contains_key(*name)) {
        return Err(format!("unknown workspace package: {name}"));
    }
    let selected: Vec<&String> = members
        .keys()
        .filter(|name| package.is_none_or(|only| only == name.as_str()))
        .collect();
    let shown: Vec<Json> = edges
        .iter()
        .filter(|edge| package.is_none_or(|only| edge.from == only || edge.to == only))
        .map(edge_json)
        .collect();
    let mut packages = Json::object();
    for name in selected {
        let member = &members[name];
        packages = packages.field(
            name,
            Json::object()
                .field("dependencies", closure(name, edges, false))
                .field("dependents", closure(name, edges, true))
                .field("path", member.path.as_str())
                .field("version", member.version.as_str()),
        );
    }
    Ok(Json::object()
        .field("edges", shown)
        .field("packages", packages)
        .field("schema_version", 1)
        .field(
            "scope",
            "workspace path dependencies; all declared kinds and targets, not resolved features",
        )
        .field("workspace_members", members.len()))
}

/// LF-delimited lines, counting a final unterminated line.
fn physical_lines(content: &[u8]) -> u64 {
    let newlines = content.iter().filter(|&&byte| byte == b'\n').count() as u64;
    newlines + u64::from(!content.is_empty() && !content.ends_with(b"\n"))
}

#[derive(Default, Clone, Copy)]
struct Count {
    files: u64,
    physical_lines: u64,
}

impl Count {
    fn json(self) -> Json {
        Json::Object(vec![
            ("files".into(), Json::Int(self.files as i64)),
            (
                "physical_lines".into(),
                Json::Int(self.physical_lines as i64),
            ),
        ])
    }
}

fn tracked_rust_files(root: &Path) -> Result<BTreeSet<String>, String> {
    let output = Command::new("git")
        .args(["ls-files", "-z", "--", "*.rs"])
        .current_dir(root)
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !output.status.success() {
        return Err("git ls-files failed".into());
    }
    output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| {
            String::from_utf8(path.to_vec()).map_err(|_| "tracked path is not UTF-8".to_string())
        })
        .collect()
}

/// Bytes of a tracked path that is a regular file inside the checkout.
fn read_tracked(root: &Path, file: &str) -> Result<Vec<u8>, String> {
    let path = root.join(file);
    let problem =
        || format!("tracked Rust path is missing, non-regular or outside checkout: {file}");
    let regular = path
        .symlink_metadata()
        .map(|meta| meta.is_file())
        .unwrap_or(false);
    if !regular || !resolve(&path).starts_with(root) {
        return Err(problem());
    }
    std::fs::read(&path).map_err(|_| problem())
}

fn source_stats(root: &Path, members: &Members) -> Result<Json, String> {
    // Longest member path first, so a nested crate owns its own files.
    let mut owners: Vec<(PathBuf, &String)> = members
        .iter()
        .map(|(name, member)| (PathBuf::from(&member.path), name))
        .collect();
    owners.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    let mut counts: BTreeMap<&String, Count> =
        members.keys().map(|n| (n, Count::default())).collect();
    let mut unowned = Count::default();
    for file in tracked_rust_files(root)? {
        let lines = physical_lines(&read_tracked(root, &file)?);
        let owner = owners
            .iter()
            .find(|(path, _)| Path::new(&file).starts_with(path))
            .map(|(_, name)| *name);
        let row = match owner {
            Some(name) => counts.get_mut(name).expect("every member has a row"),
            None => &mut unowned,
        };
        row.files += 1;
        row.physical_lines += lines;
    }
    let total = counts.values().fold(unowned, |sum, row| Count {
        files: sum.files + row.files,
        physical_lines: sum.physical_lines + row.physical_lines,
    });
    let mut packages = Json::object();
    for (name, row) in &counts {
        packages = packages.field(name, row.json());
    }
    Ok(Json::object()
        .field("packages", packages)
        .field("schema_version", 1)
        .field(
            "scope",
            "Git-tracked .rs paths, working-tree bytes, physical lines including blanks/comments",
        )
        .field("totals", total.json())
        .field("unowned", unowned.json()))
}

fn catalog(members: &Members, edges: &[Edge]) -> String {
    let mut out = String::from(
        "# Workspace catalog

<!-- Generated by cargo xtask codegen workspace-catalog; do not edit. -->

Workspace path dependencies from Cargo metadata. Counts include all declared
dependency kinds and targets, irrespective of active features. Direct counts
deduplicate the destination package. Transitive dependents exclude self.

",
    );
    out.push_str(&format!("Packages: {}.\n\n", members.len()));
    out.push_str("| Package | Path | Direct dependencies | Transitive dependents |\n");
    out.push_str("| --- | --- | ---: | ---: |\n");
    for (name, member) in members {
        let direct: BTreeSet<&str> = edges
            .iter()
            .filter(|edge| edge.from == *name)
            .map(|edge| edge.to.as_str())
            .collect();
        out.push_str(&format!(
            "| {name} | {} | {} | {} |\n",
            member.path,
            direct.len(),
            closure(name, edges, true).len()
        ));
    }
    out
}

/// 0 when the checked-in catalog is byte-identical to the regenerated one.
fn check_catalog(root: &Path, rendered: &str) -> u8 {
    let current = std::fs::read(root.join(CATALOG)).ok();
    if current.as_deref() != Some(rendered.as_bytes()) {
        eprintln!(
            "{CATALOG} is missing or stale; regenerate with cargo xtask codegen workspace-catalog"
        );
        return 1;
    }
    println!("{CATALOG}: up to date");
    0
}

/// The policy scripts `audit` runs: (mode, argv).
fn audit_checks(strict: bool) -> Vec<(&'static str, Vec<&'static str>)> {
    let advisory = if strict { "strict" } else { "advisory" };
    let nir = if strict {
        vec![
            "python3",
            "scripts/audit/nir_boundary_scan.py",
            "--fail-on-violation",
        ]
    } else {
        vec!["python3", "scripts/audit/nir_boundary_scan.py"]
    };
    let isolation = if strict {
        vec![
            "python3",
            "scripts/audit/arch_isolation_scan.py",
            "--fail-on-finding",
        ]
    } else {
        vec!["python3", "scripts/audit/arch_isolation_scan.py"]
    };
    vec![
        (
            "enforced",
            vec!["bash", "scripts/check/owner_boundaries.sh"],
        ),
        (
            "enforced",
            vec!["python3", "scripts/check/phase_spec_anchors.py"],
        ),
        (
            "enforced",
            vec!["python3", "scripts/test/x86_fallback_literals.py"],
        ),
        (advisory, nir),
        (advisory, isolation),
    ]
}

fn audit(root: &Path, strict: bool) -> u8 {
    let mut passed = true;
    for (mode, argv) in audit_checks(strict) {
        println!("\n==> [{mode}] {}", argv.join(" "));
        let status = Command::new(argv[0])
            .args(&argv[1..])
            .current_dir(root)
            .status();
        match status {
            Ok(status) => passed &= status.success(),
            Err(error) => {
                eprintln!("{}: {error}", argv[0]);
                passed = false;
            }
        }
    }
    println!(
        "\naudit: {}",
        if passed {
            "selected checks completed"
        } else {
            "one or more checks failed"
        }
    );
    u8::from(!passed)
}

fn execute(command: Task) -> Result<u8, String> {
    let root = root()?;
    if let Task::Audit { strict } = command {
        return Ok(audit(&root, strict));
    }
    let (members, edges) = graph(&metadata(&root)?, &root)?;
    match command {
        Task::Deps(package) => {
            print!(
                "{}",
                dependencies(&members, &edges, package.as_deref())?.render()
            );
        }
        Task::Stats => print!("{}", source_stats(&root, &members)?.render()),
        Task::Catalog { check: false } => print!("{}", catalog(&members, &edges)),
        Task::Catalog { check: true } => {
            return Ok(check_catalog(&root, &catalog(&members, &edges)));
        }
        Task::Audit { .. } => unreachable!("handled above"),
    }
    Ok(0)
}

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let parsed = match parse_args(command, args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("workspace: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match execute(parsed) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("workspace: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_for_tests() -> PathBuf {
        PathBuf::from("/checkout")
    }

    fn package(name: &str, dependencies: &[Json]) -> Json {
        Json::object()
            .field("id", name)
            .field("name", name)
            .field("version", "1.0.0")
            .field("manifest_path", format!("/checkout/{name}/Cargo.toml"))
            .field("dependencies", dependencies.to_vec())
    }

    fn dependency(path: Option<&str>, kind: Option<&str>, optional: bool) -> Json {
        Json::object()
            .field("path", path.map(str::to_string))
            .field("kind", kind.map(str::to_string))
            .field("optional", optional)
            .field("target", Option::<String>::None)
            .field("rename", Option::<String>::None)
    }

    /// a -> b (normal), a -> c (registry, no path: ignored),
    /// b -> c (dev, optional), c -> a (dev): a cycle through dev edges.
    fn example() -> (Members, Vec<Edge>) {
        let data = Json::object()
            .field("workspace_members", vec!["a", "b", "c"])
            .field(
                "packages",
                vec![
                    package(
                        "a",
                        &[
                            dependency(Some("/checkout/b"), None, false),
                            dependency(None, None, false),
                        ],
                    ),
                    package("b", &[dependency(Some("/checkout/c"), Some("dev"), true)]),
                    package("c", &[dependency(Some("/checkout/a"), Some("dev"), false)]),
                    package("outside", &[]),
                ],
            );
        graph(&data, &root_for_tests()).expect("graph")
    }

    #[test]
    fn membership_and_path_identity() {
        let (members, edges) = example();
        assert_eq!(members.keys().collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(members["b"].path, "b");
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[1].kind, "dev");
        assert!(edges[1].optional);
        assert_eq!(edges[0].kind, "normal");
    }

    #[test]
    fn an_unknown_or_duplicated_member_is_an_error() {
        let data = Json::object()
            .field("workspace_members", vec!["a", "ghost"])
            .field("packages", vec![package("a", &[])]);
        assert!(graph(&data, &root_for_tests()).is_err());
        let outside = Json::object()
            .field("workspace_members", vec!["a"])
            .field("packages", vec![package("a", &[])]);
        assert!(graph(&outside, Path::new("/elsewhere")).is_err());
    }

    #[test]
    fn closure_handles_cycles_and_reverse_edges() {
        let (members, edges) = example();
        let report = dependencies(&members, &edges, Some("a")).unwrap();
        let a = report.get("packages").unwrap().get("a").unwrap();
        let names = |key: &str| -> Vec<String> {
            a.get(key)
                .and_then(Json::as_array)
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(names("dependencies"), ["b", "c"]);
        assert_eq!(names("dependents"), ["b", "c"]);
        assert!(dependencies(&members, &edges, Some("unknown")).is_err());
    }

    #[test]
    fn a_package_report_keeps_only_incident_edges() {
        let (members, edges) = example();
        let whole = dependencies(&members, &edges, None).unwrap();
        assert_eq!(
            whole.get("edges").and_then(Json::as_array).unwrap().len(),
            3
        );
        // b touches a->b and b->c, but not c->a.
        let only_b = dependencies(&members, &edges, Some("b")).unwrap();
        assert_eq!(
            only_b.get("edges").and_then(Json::as_array).unwrap().len(),
            2
        );
    }

    #[test]
    fn the_report_is_canonical_json_with_sorted_keys() {
        let (members, edges) = example();
        let text = dependencies(&members, &edges, Some("b")).unwrap().render();
        let positions: Vec<usize> = [
            "\"edges\"",
            "\"packages\"",
            "\"schema_version\"",
            "\"scope\"",
            "\"workspace_members\"",
        ]
        .iter()
        .map(|key| text.find(key).unwrap())
        .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
        let edge = text.find("\"from\"").unwrap();
        assert!(edge < text.find("\"kind\"").unwrap());
        assert!(text.contains("\"rename\": null"));
        assert!(text.ends_with("}\n"));
    }

    #[test]
    fn the_catalog_is_deterministic_and_counts_correctly() {
        let (members, edges) = example();
        let mut shuffled = edges.clone();
        shuffled.reverse();
        let text = catalog(&members, &edges);
        assert_eq!(text, catalog(&members, &shuffled));
        assert!(text.contains("| a | a | 1 | 2 |"), "{text}");
        assert!(text.contains("Packages: 3.\n"));
    }

    #[test]
    fn physical_line_counts() {
        for (content, expected) in [
            (&b""[..], 0),
            (b"x", 1),
            (b"x\n", 1),
            (b"x\r\n\r\n", 2),
            (b"\nx", 2),
        ] {
            assert_eq!(physical_lines(content), expected, "{content:?}");
        }
    }

    #[test]
    fn the_catalog_check_rejects_missing_or_stale_output() {
        let (members, edges) = example();
        let rendered = catalog(&members, &edges);
        let root = std::env::temp_dir().join(format!("xtask-catalog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(check_catalog(&root, &rendered), 1, "missing");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(root.join(CATALOG), "stale\n").unwrap();
        assert_eq!(check_catalog(&root, &rendered), 1, "stale");
        std::fs::write(root.join(CATALOG), &rendered).unwrap();
        assert_eq!(check_catalog(&root, &rendered), 0, "current");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_tracked_path_that_is_missing_or_escapes_the_checkout_is_an_error() {
        let root = std::env::temp_dir().join(format!("xtask-tracked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        std::fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
        assert_eq!(read_tracked(&root, "a.rs").unwrap(), b"fn a() {}\n");
        assert!(read_tracked(&root, "gone.rs").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("a.rs", root.join("link.rs")).unwrap();
            assert!(
                read_tracked(&root, "link.rs").is_err(),
                "symlinks are refused"
            );
            // A regular file reached through a symlinked directory leaves the checkout.
            let outside = root.with_file_name("xtask-tracked-outside");
            let _ = std::fs::remove_dir_all(&outside);
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("b.rs"), "fn b() {}\n").unwrap();
            std::os::unix::fs::symlink(&outside, root.join("dir")).unwrap();
            assert!(
                read_tracked(&root, "dir/b.rs").is_err(),
                "escape through a directory link"
            );
            let _ = std::fs::remove_dir_all(&outside);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn arguments_are_parsed_strictly() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_args("deps", &[]), Ok(Task::Deps(None)));
        for form in [["-p", "x"], ["--package", "x"]] {
            assert_eq!(
                parse_args("deps", &args(&form)),
                Ok(Task::Deps(Some("x".into())))
            );
        }
        assert_eq!(
            parse_args("deps", &args(&["--package=x"])),
            Ok(Task::Deps(Some("x".into())))
        );
        assert!(parse_args("deps", &args(&["-p"])).is_err());
        assert!(parse_args("deps", &args(&["-p", "x", "y"])).is_err());
        assert!(parse_args("deps", &args(&["--nope"])).is_err());
        assert!(parse_args("stats", &args(&["x"])).is_err());
        assert_eq!(
            parse_args("audit", &args(&["--strict"])),
            Ok(Task::Audit { strict: true })
        );
        assert_eq!(parse_args("audit", &[]), Ok(Task::Audit { strict: false }));
        assert!(parse_args("audit", &args(&["--strict", "--strict"])).is_err());
        assert_eq!(
            parse_args("codegen", &args(&["workspace-catalog", "--check"])),
            Ok(Task::Catalog { check: true })
        );
        assert!(parse_args("codegen", &[]).is_err());
        assert!(parse_args("codegen", &args(&["other"])).is_err());
    }

    #[test]
    fn strict_audit_turns_the_advisory_scans_into_gates() {
        let loose = audit_checks(false);
        let strict = audit_checks(true);
        assert_eq!(loose.len(), 5);
        assert_eq!(loose[3].0, "advisory");
        assert_eq!(strict[3].0, "strict");
        assert!(strict[3].1.contains(&"--fail-on-violation"));
        assert!(strict[4].1.contains(&"--fail-on-finding"));
        assert!(!loose[3].1.contains(&"--fail-on-violation"));
        // The enforced checks do not depend on the flag.
        assert_eq!(loose[..3], strict[..3]);
    }

    #[test]
    fn this_workspace_graph_is_well_formed() {
        let root = root().expect("root");
        let (members, edges) =
            graph(&metadata(&root).expect("cargo metadata"), &root).expect("graph");
        assert_eq!(members["xtask"].path, "xtask");
        assert!(members.len() > 10);
        assert!(
            edges
                .windows(2)
                .all(|pair| (&pair[0].from, &pair[0].to) <= (&pair[1].from, &pair[1].to)),
            "edges are sorted"
        );
        assert!(
            edges
                .iter()
                .all(|e| members.contains_key(&e.from) && members.contains_key(&e.to))
        );
    }
}

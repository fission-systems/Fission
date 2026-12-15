//! `fission_cli skill` prints the agent guide that is compiled into the binary.

use std::process::Command;

#[test]
fn skill_prints_the_guide_in_the_repository() {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("skill")
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli skill");
    assert_eq!(output.status.code(), Some(0));

    let on_disk = std::fs::read_to_string(format!(
        "{}/../../skills/fission/SKILL.md",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("read skills/fission/SKILL.md");
    assert_eq!(String::from_utf8_lossy(&output.stdout), on_disk);
    assert!(on_disk.starts_with("---\nname: fission-cli\n"));
}

fn repo_file(rel: &str) -> String {
    let path = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {rel}: {error}"))
}

fn repo_json(rel: &str) -> serde_json::Value {
    serde_json::from_str(&repo_file(rel)).unwrap_or_else(|error| panic!("{rel}: {error}"))
}

/// The Claude Code plugin ships a copy of the guide (a plugin is copied into
/// the client's cache, so it cannot link to `skills/fission/SKILL.md`). The
/// copy must be what this binary prints.
#[test]
fn the_claude_plugin_skill_is_what_the_binary_prints() {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("skill")
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli skill");
    assert_eq!(output.status.code(), Some(0));
    let copy = repo_file("packaging/claude-plugin/skills/fission-cli/SKILL.md");
    assert!(
        String::from_utf8_lossy(&output.stdout) == copy,
        "packaging/claude-plugin/skills/fission-cli/SKILL.md differs from `fission_cli skill`; \
         run scripts/release/sync_claude_plugin_skill.sh <path to fission_cli>"
    );
}

/// The marketplace points at the plugin, the plugin's MCP server is
/// `fission_cli mcp`, and the skill's directory is named after the skill.
#[test]
fn the_claude_plugin_manifests_agree_with_each_other() {
    let marketplace = repo_json(".claude-plugin/marketplace.json");
    let plugins = marketplace["plugins"].as_array().expect("plugins");
    assert_eq!(plugins.len(), 1);
    let source = plugins[0]["source"].as_str().expect("source");
    assert_eq!(source, "./packaging/claude-plugin");
    let root = source.trim_start_matches("./");

    let plugin = repo_json(&format!("{root}/.claude-plugin/plugin.json"));
    assert_eq!(plugin["name"], plugins[0]["name"]);

    let mcp = repo_json(&format!("{root}/.mcp.json"));
    let servers = mcp["mcpServers"].as_object().expect("mcpServers");
    assert_eq!(servers.len(), 1);
    let server = &servers["fission"];
    assert_eq!(server["command"], "fission_cli");
    assert_eq!(server["args"], serde_json::json!(["mcp"]));

    let skill = repo_file(&format!("{root}/skills/fission-cli/SKILL.md"));
    assert!(skill.starts_with("---\nname: fission-cli\n"));
}

// ── skill --install ─────────────────────────────────────────────────────────

/// A directory of its own under the system temp dir, removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fission-skill-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    /// `rel` with `/` separators, joined one component at a time so the
    /// path is spelled as the CLI spells it on every host.
    fn join(&self, rel: &str) -> std::path::PathBuf {
        rel.split('/')
            .fold(self.0.clone(), |path, part| path.join(part))
    }

    fn arg(&self) -> &str {
        self.0.to_str().expect("utf-8 path")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `fission_cli` with `home` as the only home directory it can see, so a
/// test never reads or writes the real one.
fn cli_in_home(home: &Scratch, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env_remove("CODEX_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .env("HOME", home.arg())
        .env("USERPROFILE", home.arg())
        .output()
        .expect("run fission_cli")
}

fn stdout_json(output: &std::process::Output) -> serde_json::Value {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error}): {text}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn printed_guide() -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("skill")
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli skill");
    assert_eq!(output.status.code(), Some(0));
    output.stdout
}

fn statuses(report: &serde_json::Value) -> Vec<(String, String)> {
    report["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .map(|row| {
            (
                row["status"].as_str().unwrap().to_string(),
                row["previous"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn pair(status: &str, previous: &str) -> (String, String) {
    (status.to_string(), previous.to_string())
}

/// `--dir` writes `DIR/fission/SKILL.md` with exactly the bytes `skill`
/// prints, and a second run finds it unchanged and does not rewrite it.
#[test]
fn install_into_a_dir_writes_the_guide_and_is_idempotent() {
    let home = Scratch::new("idempotent-home");
    let dir = Scratch::new("idempotent-dir");
    let skill_md = dir.join("fission/SKILL.md");

    let first = cli_in_home(&home, &["skill", "--install", "--dir", dir.arg(), "--json"]);
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    let report = stdout_json(&first);
    assert_eq!(statuses(&report), vec![pair("installed", "absent")]);
    assert_eq!(report["targets"][0]["agent"], serde_json::Value::Null);
    assert_eq!(report["targets"][0]["path"], skill_md.to_str().unwrap());
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["warnings"], serde_json::json!([]));
    let guide = printed_guide();
    assert_eq!(std::fs::read(&skill_md).expect("installed"), guide);
    assert_eq!(report["bytes"], guide.len());

    let modified = std::fs::metadata(&skill_md).unwrap().modified().unwrap();
    let second = cli_in_home(&home, &["skill", "--install", "--dir", dir.arg(), "--json"]);
    assert_eq!(second.status.code(), Some(0), "{second:?}");
    assert_eq!(
        statuses(&stdout_json(&second)),
        vec![pair("unchanged", "same")]
    );
    assert_eq!(
        std::fs::metadata(&skill_md).unwrap().modified().unwrap(),
        modified,
        "an unchanged guide was rewritten"
    );
}

/// A SKILL.md that differs (a local edit, another version's guide) is left
/// alone and reported, until `--force` replaces it.
#[test]
fn install_refuses_to_overwrite_a_different_file_without_force() {
    let home = Scratch::new("force-home");
    let dir = Scratch::new("force-dir");
    let skill_md = dir.join("fission/SKILL.md");
    std::fs::create_dir_all(skill_md.parent().unwrap()).unwrap();
    std::fs::write(&skill_md, "my own notes\n").unwrap();

    let refused = cli_in_home(&home, &["skill", "--install", "--dir", dir.arg(), "--json"]);
    assert_eq!(refused.status.code(), Some(0), "{refused:?}");
    let report = stdout_json(&refused);
    assert_eq!(statuses(&report), vec![pair("skipped", "differs")]);
    assert_eq!(report["warnings"][0]["code"], "skill_differs");
    assert_eq!(
        std::fs::read_to_string(&skill_md).unwrap(),
        "my own notes\n"
    );

    // The human form says so too.
    let human = cli_in_home(&home, &["skill", "--install", "--dir", dir.arg()]);
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("skipped (differs)"), "{text}");
    assert!(text.contains("--force"), "{text}");

    // Under the contract the envelope carries the warning.
    let envelope = stdout_json(&cli_in_home(
        &home,
        &[
            "--contract",
            "v1",
            "skill",
            "--install",
            "--dir",
            dir.arg(),
            "--json",
        ],
    ));
    assert_eq!(envelope["ok"], true, "{envelope}");
    assert_eq!(
        envelope["warnings"][0]["code"], "skill_differs",
        "{envelope}"
    );

    let forced = cli_in_home(
        &home,
        &[
            "skill",
            "--install",
            "--dir",
            dir.arg(),
            "--force",
            "--json",
        ],
    );
    assert_eq!(forced.status.code(), Some(0), "{forced:?}");
    assert_eq!(
        statuses(&stdout_json(&forced)),
        vec![pair("installed", "differs")]
    );
    assert_eq!(std::fs::read(&skill_md).unwrap(), printed_guide());
}

/// `--dry-run` reports what would happen and writes nothing.
#[test]
fn dry_run_writes_nothing() {
    let home = Scratch::new("dry-home");
    let dir = Scratch::new("dry-dir");
    let output = cli_in_home(
        &home,
        &[
            "skill",
            "--install",
            "--dir",
            dir.arg(),
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["dry_run"], true);
    assert_eq!(statuses(&report), vec![pair("installed", "absent")]);
    assert!(!dir.join("fission").exists(), "--dry-run created files");
}

/// Without `--dir`, each agent whose home directory exists gets the guide in
/// its documented user skill directory; absent agents get nothing.
#[test]
fn install_finds_the_agents_present_in_home() {
    let home = Scratch::new("agents-home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(home.join(".config/opencode")).unwrap();

    let output = cli_in_home(&home, &["skill", "--install", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = stdout_json(&output);
    let rows: Vec<(String, String)> = report["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["agent"].as_str().unwrap().to_string(),
                row["path"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let path = |rel: &str| home.join(rel).to_str().unwrap().to_string();
    assert_eq!(
        rows,
        vec![
            (
                "claude-code".to_string(),
                path(".claude/skills/fission/SKILL.md")
            ),
            (
                "opencode".to_string(),
                path(".config/opencode/skills/fission/SKILL.md")
            ),
        ]
    );
    let guide = printed_guide();
    for (_, file) in &rows {
        assert_eq!(std::fs::read(file).unwrap(), guide, "{file}");
    }
    assert!(
        !home.join(".agents").exists(),
        "Codex is not installed here"
    );

    // Codex: present through ~/.codex, installs into ~/.agents/skills.
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let report = stdout_json(&cli_in_home(&home, &["skill", "--install", "--json"]));
    assert_eq!(
        statuses(&report),
        vec![
            pair("unchanged", "same"),
            pair("installed", "absent"),
            pair("unchanged", "same"),
        ]
    );
    assert_eq!(report["targets"][1]["agent"], "codex");
    assert_eq!(
        std::fs::read(home.join(".agents/skills/fission/SKILL.md")).unwrap(),
        guide
    );
}

/// No agent and no `--dir`: nothing to do is a usage error (exit 2,
/// `usage_error` under the contract), not a silent success.
#[test]
fn install_with_no_agent_and_no_dir_is_a_usage_error() {
    let home = Scratch::new("empty-home");
    let plain = cli_in_home(&home, &["skill", "--install"]);
    assert_eq!(plain.status.code(), Some(2), "{plain:?}");
    assert!(String::from_utf8_lossy(&plain.stderr).contains("--dir"));

    let contract = cli_in_home(&home, &["--contract", "v1", "skill", "--install", "--json"]);
    assert_eq!(contract.status.code(), Some(2), "{contract:?}");
    let envelope = stdout_json(&contract);
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["error"]["code"], "usage_error", "{envelope}");
}

/// The install flags need `--install`; plain `skill` is unchanged.
#[test]
fn install_flags_need_install() {
    let home = Scratch::new("flags-home");
    for flag in [
        &["--dry-run"][..],
        &["--force"],
        &["--json"],
        &["--dir", "x"],
    ] {
        let mut args = vec!["skill"];
        args.extend_from_slice(flag);
        let output = cli_in_home(&home, &args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
    }
    // Plain `skill` under the contract still needs `--json`, as before.
    let contract = cli_in_home(&home, &["--contract", "v1", "skill"]);
    assert_eq!(contract.status.code(), Some(2));
    assert_eq!(stdout_json(&contract)["error"]["code"], "json_required");
}

#[test]
fn install_reports_every_target_when_one_cannot_be_read() {
    let home = Scratch::new("partial-install");
    // A directory at SKILL.md causes a read error even for uid 0.
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(home.join(".config/opencode/skills/fission/SKILL.md")).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let out = cli_in_home(&home, &["--contract", "v1", "skill", "--install", "--json"]);
    let envelope = stdout_json(&out);
    assert_eq!(out.status.code(), Some(4), "{envelope}");
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["error"]["code"], "partial_failure");
    assert_eq!(
        statuses(&envelope["data"]),
        vec![
            pair("installed", "absent"),
            pair("installed", "absent"),
            pair("failed", "unknown")
        ]
    );
    assert!(envelope["data"]["targets"][2]["error"].is_string());
    assert_eq!(
        std::fs::read(home.join(".claude/skills/fission/SKILL.md")).unwrap(),
        printed_guide()
    );
    let again = cli_in_home(&home, &["skill", "--install", "--json"]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(
        statuses(&stdout_json(&again)),
        vec![
            pair("unchanged", "same"),
            pair("unchanged", "same"),
            pair("failed", "unknown")
        ]
    );
}

#[test]
fn single_target_failure_retains_report_and_nonzero_exit() {
    let home = Scratch::new("blocked-install");
    let blocked = home.join("blocked");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let out = cli_in_home(
        &home,
        &[
            "--contract",
            "v1",
            "skill",
            "--install",
            "--dir",
            blocked.to_str().unwrap(),
            "--json",
        ],
    );
    let envelope = stdout_json(&out);
    assert_eq!(out.status.code(), Some(1), "{envelope}");
    assert_eq!(envelope["error"]["code"], "all_items_failed");
    assert_eq!(envelope["data"]["targets"][0]["status"], "failed");
    assert!(envelope["data"]["targets"][0]["error"].is_string());
    assert_eq!(std::fs::read(blocked).unwrap(), b"not a directory");
}

#[cfg(unix)]
#[test]
fn install_reports_permission_failure_and_successful_write() {
    use std::os::unix::fs::PermissionsExt;
    let home = Scratch::new("partial-install-permission");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    let readonly = home.join(".config/opencode/skills");
    std::fs::create_dir_all(&readonly).unwrap();
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Privileged runners can bypass mode bits. Restore permissions and skip
    // only this fault injection; the path-type tests run for every uid.
    let probe = readonly.join("probe");
    if std::fs::write(&probe, b"probe").is_ok() {
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let out = cli_in_home(&home, &["--contract", "v1", "skill", "--install", "--json"]);
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o755)).unwrap();
    let envelope = stdout_json(&out);
    assert_eq!(out.status.code(), Some(4), "{envelope}");
    assert_eq!(
        statuses(&envelope["data"]),
        vec![pair("installed", "absent"), pair("failed", "absent")]
    );
    assert!(envelope["data"]["targets"][1]["error"].is_string());
}

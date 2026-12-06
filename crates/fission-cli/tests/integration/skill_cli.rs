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

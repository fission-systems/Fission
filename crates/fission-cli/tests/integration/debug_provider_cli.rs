//! `debug --provider`: a third-party `debug/1` provider behind the CLI
//! (ADR 0041, RFC 0001).

#![cfg(feature = "debugger")]

use serde_json::Value;
use std::process::{Command, Output};

const TARGET: &str = r#"{"kind":"pid","pid":4242}"#;

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

fn refusal(args: &[&str]) -> String {
    let output = cli(args);
    assert!(!output.status.success(), "{args:?} was accepted");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn provider_flags_conflict_with_other_backends() {
    for (args, expected) in [
        (
            &["debug", "--emulator", "--provider", "p", "capabilities"][..],
            "cannot be used with",
        ),
        (
            &[
                "debug",
                "--target",
                "gdb-remote://127.0.0.1:1",
                "--provider",
                "p",
                "capabilities",
            ],
            "cannot be used with",
        ),
        (
            &["debug", "--provider-target", TARGET, "capabilities"],
            "required arguments were not provided",
        ),
    ] {
        let output = cli(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}

#[test]
fn a_one_shot_command_refuses_a_provider() {
    let stderr = refusal(&["debug", "--provider", "p", "regs"]);
    assert!(
        stderr.contains("--provider") && stderr.contains("session"),
        "{stderr}"
    );
}

#[test]
fn a_session_needs_a_provider_target() {
    let stderr = refusal(&["debug", "--provider", "p", "session", "-c", "regs"]);
    assert!(stderr.contains("--provider-target"), "{stderr}");
    // Checked before the provider is looked for.
    let stderr = refusal(&[
        "debug",
        "--provider",
        "p",
        "--provider-target",
        "[1]",
        "session",
        "-c",
        "regs",
    ]);
    assert!(stderr.contains("`kind`"), "{stderr}");
}

#[test]
fn attach_and_a_binary_path_are_refused() {
    let base = [
        "debug",
        "--provider",
        "p",
        "--provider-target",
        TARGET,
        "session",
        "-c",
        "regs",
    ];
    for extra in [
        &["--attach", "1"][..],
        &["a.out"],
        &["--stdin", "in.txt"],
        &["--rhai", "s.rhai"],
        &["--arg", "x"],
    ] {
        let args: Vec<&str> = base.iter().chain(extra).copied().collect();
        let stderr = refusal(&args);
        assert!(
            stderr.contains("`--provider` cannot be combined with"),
            "{extra:?}: {stderr}"
        );
    }
}

#[test]
fn a_missing_manifest_is_provider_unavailable() {
    for command in [&["session", "-c", "regs"][..], &["capabilities"]] {
        let mut args = vec![
            "--contract",
            "v1",
            "debug",
            "--provider",
            "/nonexistent/provider.json",
            "--provider-target",
            TARGET,
        ];
        args.extend_from_slice(command);
        args.push("--json");
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(6), "{command:?}");
        let body: Value = serde_json::from_slice(&output.stdout).expect("one envelope");
        assert_eq!(body["error"]["code"], "provider_unavailable");
        assert_eq!(body["error"]["retryable"], false);
    }
}

/// A provider written in `sh`: a process stopped on one thread. `debug.step`
/// makes it exit without an answer.
#[cfg(unix)]
mod fake {
    use super::*;
    use fission_util::tempdir::{TempDir, tempdir};
    use serde_json::json;
    use std::path::PathBuf;
    use std::process::Stdio;

    const SCRIPT: &str = r#"
while IFS= read -r line; do
  id=${line#*\"id\":}
  id=${id%%[,\}]*}
  reply() { printf '{"version":1,"id":%s,"result":%s}\n' "$id" "$1"; }
  case "$line" in
    *'"method":"hello"'*) reply '{"protocol":1,"peer":{"name":"fake","version":"0.1.0"},"namespaces":[{"name":"debug","version":1,"methods":["debug.attach","debug.detach","debug.registers.read","debug.step"],"notifications":["debug.stopped"],"features":{}}],"capabilities":[],"limits":{"max_frame_bytes":65536,"max_in_flight":1}}' ;;
    *'"method":"debug.attach"'*) reply '{"arch":"x86_64","language_id":"x86:LE:64:default","contexts":[{"id":7,"kind":"thread"}],"stop":{"reason":"interrupt","context":7,"pc":"0x401000"}}' ;;
    *'"method":"debug.registers.read"'*) reply '[{"name":"rip","bits":64,"value":"0x401000"}]' ;;
    *'"method":"debug.step"'*) echo 'fake: going down' >&2; exit 3 ;;
    *'"method":"debug.detach"'*) reply '{}' ;;
    *'"method":"$/shutdown"'*) reply '{}'; exit 0 ;;
  esac
done
"#;

    struct Fake {
        home: TempDir,
        manifest: PathBuf,
    }

    impl Fake {
        fn install() -> Self {
            Self::with_script(SCRIPT)
        }

        fn with_script(source: &str) -> Self {
            let home = tempdir().expect("temporary directory");
            let script = home.path().join("fake.sh");
            std::fs::write(&script, source).expect("write script");
            let manifest = home.path().join("fake.json");
            let value = json!({
                "id": "fake",
                "version": "0.1.0",
                "protocol": [1],
                "exec": { "path": "/bin/sh", "args": [script] },
                "namespaces": [{ "name": "debug", "version": 1 }],
            });
            std::fs::write(&manifest, value.to_string()).expect("write manifest");
            Self { home, manifest }
        }

        /// Run `debug --provider <fake> ...`, keeping the provider's cache
        /// inside the temporary directory.
        fn debug(&self, contract: &[&str], target: &str, command: &[&str]) -> Output {
            Command::new(env!("CARGO_BIN_EXE_fission_cli"))
                .args(contract)
                .arg("debug")
                .arg("--provider")
                .arg(&self.manifest)
                .args(["--provider-target", target])
                .args(command)
                .env_remove("FISSION_CONTRACT")
                .env("HOME", self.home.path())
                .env("XDG_CACHE_HOME", self.home.path())
                .env("XDG_CONFIG_HOME", self.home.path())
                .stdin(Stdio::null())
                .output()
                .expect("run fission_cli")
        }
    }

    fn report(output: &Output) -> Value {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "no JSON report ({error}); stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    #[test]
    fn a_session_reports_provenance_and_detaches() {
        let fake = Fake::install();
        let output = fake.debug(&[], TARGET, &["session", "-c", "regs", "--json"]);
        let report = report(&output);
        assert!(output.status.success(), "{report:#}");
        assert_eq!(report["backend"], "provider");
        assert_eq!(report["pid"], 4242);
        assert_eq!(report["results"][0]["status"], "ok", "{report:#}");
        assert_eq!(report["final"]["pc"], "0x401000");
        assert_eq!(report["cleanup"]["status"], "detached");
        let provenance = &report["provenance"]["providers"][0];
        assert_eq!(provenance["provider"], "fake");
        assert_eq!(provenance["version"], "0.1.0");
        assert_eq!(provenance["pinned"], false);
    }

    #[test]
    fn a_target_without_a_process_id_has_none() {
        let fake = Fake::install();
        let output = fake.debug(
            &[],
            r#"{"kind":"dump","path":"core.dmp"}"#,
            &["session", "-c", "regs", "--json"],
        );
        let report = report(&output);
        assert!(output.status.success(), "{report:#}");
        assert_eq!(report["pid"], Value::Null);
    }

    #[test]
    fn capabilities_report_the_providers_methods() {
        let fake = Fake::install();
        let output = fake.debug(&[], TARGET, &["capabilities", "--json"]);
        let report = report(&output);
        assert!(output.status.success(), "{report:#}");
        assert_eq!(report["backend"], "provider");
        assert_eq!(report["features"], json!({}));
        assert_eq!(report["provenance"]["providers"][0]["provider"], "fake");
        let support = |name: &str| {
            report["operations"]
                .as_array()
                .expect("operations")
                .iter()
                .find(|entry| entry["operation"] == name)
                .expect("listed")["support"]["status"]
                .clone()
        };
        assert_eq!(support("attach"), "supported");
        assert_eq!(support("memory_read"), "unsupported");
    }

    #[test]
    fn an_interactive_session_carries_provenance() {
        let fake = Fake::install();
        let output = fake.debug(&[], TARGET, &["session", "--interactive", "-c", "regs"]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let frames: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).expect("frame"))
            .collect();
        assert!(output.status.success(), "{stdout}");
        for (frame, kind) in [
            (frames.first(), "session_started"),
            (frames.last(), "session_ended"),
        ] {
            let frame = frame.expect("frames");
            assert_eq!(frame["type"], kind);
            assert_eq!(frame["backend"], "provider");
            assert_eq!(frame["provenance"]["providers"][0]["provider"], "fake");
        }
        assert_eq!(frames.last().expect("end")["cleanup"]["status"], "detached");
    }

    /// `features.pull_events`: nothing is pushed, so the stop after `continue`
    /// is the one `debug.events.poll` answers.
    #[test]
    fn a_provider_that_must_be_polled_is_polled() {
        let polled = SCRIPT
            .replace(
                r#""debug.step"],"notifications":["debug.stopped"],"features":{}"#,
                r#""debug.step","debug.continue","debug.events.poll"],"notifications":[],"features":{"pull_events":true}"#,
            )
            .replace(
                r#"    *'"method":"debug.detach"'*)"#,
                r#"    *'"method":"debug.continue"'*) reply '{}' ;;
    *'"method":"debug.events.poll"'*) reply '{"event":{"type":"stop","stop":{"reason":"breakpoint","context":7,"pc":"0x401010"}}}' ;;
    *'"method":"debug.detach"'*)"#,
            );
        assert_eq!(polled.matches("debug.events.poll").count(), 2, "{polled}");
        let fake = Fake::with_script(&polled);
        let output = fake.debug(
            &[],
            TARGET,
            &[
                "session",
                "-c",
                "continue",
                "-c",
                "event --timeout-ms 100",
                "--json",
            ],
        );
        let report = report(&output);
        assert!(output.status.success(), "{report:#}");
        assert_eq!(report["final"]["stop"], "breakpoint:0x401010", "{report:#}");
    }

    #[test]
    fn dropped_notifications_are_counted_in_the_report() {
        // 1500 log lines before the answer: more than a second may carry.
        let chatty = SCRIPT.replace(
            r#"*'"method":"debug.registers.read"'*) "#,
            r#"*'"method":"debug.registers.read"'*) n=0; while [ $n -lt 1500 ]; do printf '{"version":1,"method":"$/log","params":{}}\n'; n=$((n+1)); done; "#,
        );
        let fake = Fake::with_script(&chatty);
        let output = fake.debug(&[], TARGET, &["session", "-c", "regs", "--json"]);
        let report = report(&output);
        assert!(output.status.success(), "{report:#}");
        let dropped = report["provenance"]["providers"][0]["notifications_dropped"].as_u64();
        assert!(dropped > Some(0), "{report:#}");
    }

    /// The target is still held: saying nothing would look like success.
    #[test]
    fn a_release_that_fails_is_reported_and_fails_the_session() {
        let stuck = SCRIPT.replace(
            r#"*'"method":"debug.detach"'*) reply '{}' ;;"#,
            r#"*'"method":"debug.detach"'*) printf '{"version":1,"id":%s,"error":{"code":"target","message":"EndSession failed"}}\n' "$id" ;;"#,
        );
        let fake = Fake::with_script(&stuck);

        let output = fake.debug(&[], TARGET, &["session", "-c", "regs"]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "{stdout}");
        assert!(stdout.contains("cleanup: failed"), "{stdout}");
        assert!(stdout.contains("EndSession failed"), "{stdout}");
        assert!(stdout.contains("provider: fake 0.1.0"), "{stdout}");

        let output = fake.debug(&[], TARGET, &["session", "-c", "regs", "--json"]);
        assert!(!output.status.success());
        assert_eq!(report(&output)["cleanup"]["status"], "failed");

        let output = fake.debug(&[], TARGET, &["session", "--interactive", "-c", "regs"]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "{stdout}");
        assert!(stdout.contains("EndSession failed"), "{stdout}");
    }

    #[test]
    fn a_provider_that_dies_is_provider_failed() {
        let fake = Fake::install();
        // Not even `--keep-going` carries on past a dead provider.
        let commands = [
            "session",
            "-c",
            "step",
            "-c",
            "regs",
            "--keep-going",
            "--json",
        ];
        let output = fake.debug(&[], TARGET, &commands);
        let report = report(&output);
        assert!(!output.status.success(), "{report:#}");
        assert_eq!(
            report["results"].as_array().map(Vec::len),
            Some(1),
            "{report:#}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("provider `fake` failed"), "{stderr}");
        assert!(stderr.contains("going down"), "{stderr}");

        let output = fake.debug(&["--contract", "v1"], TARGET, &commands);
        assert_eq!(output.status.code(), Some(1));
        let body = self::report(&output);
        assert_eq!(body["error"]["code"], "provider_failed", "{body:#}");
        assert_eq!(body["error"]["retryable"], true);
    }

    /// `continue` answers, and what follows it is not a stop.
    fn malformed_stop() -> Fake {
        let script = SCRIPT
            .replace(r#""debug.step"]"#, r#""debug.step","debug.continue"]"#)
            .replace(
                r#"    *'"method":"debug.detach"'*)"#,
                r#"    *'"method":"debug.continue"'*) reply '{}'; printf '{"version":1,"method":"debug.stopped","params":{"reason":"breakpoint"}}\n' ;;
    *'"method":"debug.detach"'*)"#,
            );
        assert!(script.matches("debug.continue").count() == 2);
        Fake::with_script(&script)
    }

    /// Whether the session reads it after `continue` or only when it detaches,
    /// the provider broke the protocol. The target is released all the same.
    #[test]
    fn a_malformed_stop_is_provider_failed() {
        let fake = malformed_stop();
        let output = fake.debug(&[], TARGET, &["session", "-c", "continue", "--json"]);
        let report = report(&output);
        assert!(!output.status.success(), "{report:#}");
        assert_eq!(report["cleanup"]["status"], "detached", "{report:#}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("without `context` and `pc`"), "{stderr}");
        assert!(!stderr.contains("failed to release"), "{stderr}");

        // Not even `--keep-going` carries on past it: `event` waits for it.
        let commands = [
            "session",
            "-c",
            "continue",
            "-c",
            "event --timeout-ms 20000",
        ];
        let commands = [&commands[..], &["-c", "threads", "--keep-going", "--json"]].concat();
        let output = fake.debug(&["--contract", "v1"], TARGET, &commands);
        assert_eq!(output.status.code(), Some(1));
        let body = self::report(&output);
        assert_eq!(body["error"]["code"], "provider_failed", "{body:#}");
    }

    #[test]
    fn a_malformed_stop_ends_an_interactive_session() {
        let output =
            malformed_stop().debug(&[], TARGET, &["session", "--interactive", "-c", "continue"]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "{stdout}");
        let end = stdout.lines().last().expect("frames");
        let end: Value = serde_json::from_str(end).expect("frame");
        assert_eq!(end["type"], "session_ended");
        assert_eq!(end["reason"], "provider_failed", "{end:#}");
        assert_eq!(end["cleanup"]["status"], "detached", "{end:#}");
    }

    #[test]
    fn human_output_holds_no_control_characters_of_the_provider() {
        let hostile = SCRIPT.replace(r#""version":"0.1.0"}"#, r#""version":"0.1\u001b[2J"}"#);
        assert_ne!(hostile, SCRIPT);
        let fake = Fake::with_script(&hostile);
        for command in [&["session", "-c", "regs"][..], &["capabilities"]] {
            let output = fake.debug(&[], TARGET, command);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{stdout}");
            assert!(stdout.contains("fake 0.1"), "{stdout}");
            assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
        }
    }
}

//! A provider that misbehaves on request, for this crate's tests.
//!
//! The first argument chooses the handshake: `ok`, `v0`, `other-namespace`,
//! `silent-hello` or `ignore-shutdown`. After that, the method name chooses
//! the behaviour.

use std::io::{BufRead, Write};

use serde_json::{Value, json};

fn send(value: &Value) {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    // A test that has seen enough closes the pipe; that is not the stub's error.
    let _ = writeln!(out, "{value}").and_then(|()| out.flush());
}

fn answer(id: &Value, result: Value) {
    send(&json!({"version": 1, "id": id, "result": result}));
}

fn refuse(id: &Value, code: &str) {
    send(&json!({"version": 1, "id": id, "error": {"code": code, "message": "stub refuses"}}));
}

fn notify(method: &str, params: Value) {
    send(&json!({"version": 1, "method": method, "params": params}));
}

fn hello(mode: &str, id: &Value) {
    match mode {
        "v0" => refuse(id, "version_mismatch"),
        "silent-hello" => {}
        _ => {
            let name = if mode == "other-namespace" {
                "prove"
            } else {
                "debug"
            };
            answer(
                id,
                json!({
                    "protocol": 1,
                    "peer": {"name": "stub", "version": "9.8.7"},
                    "namespaces": [{
                        "name": name, "version": 1,
                        "methods": ["echo"],
                        "notifications": ["debug.stopped"],
                        "features": {},
                    }],
                    "capabilities": ["echo"],
                    "limits": {"max_frame_bytes": 4096, "max_in_flight": 1},
                }),
            );
        }
    }
}

fn environment() -> Value {
    let names: Vec<String> = std::env::vars_os()
        .map(|(name, _)| name.to_string_lossy().into_owned())
        .collect();
    json!({
        "names": names,
        "cwd": std::env::current_dir().ok(),
        "scratch": std::env::var("PROVIDER_SCRATCH").ok(),
        "cache": std::env::var("PROVIDER_CACHE").ok(),
    })
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "ok".to_string());
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let mut pending = None;
    while let Some(Ok(line)) = lines.next() {
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = message["id"].clone();
        let params = message["params"].clone();
        match message["method"].as_str().unwrap_or("") {
            "hello" => hello(&mode, &id),
            "$/shutdown" if mode != "ignore-shutdown" => answer(&id, json!({})),
            "$/shutdown" => {}
            "$/cancel" => {
                if let Some(waiting) = pending.take() {
                    refuse(&waiting, "cancelled");
                }
            }
            "echo" => answer(&id, params),
            "env" => answer(&id, environment()),
            // Answers only when cancelled.
            "slow" => {
                eprintln!("stub: taking my time");
                pending = Some(id);
            }
            // Never answers, cancelled or not.
            "deaf" => {}
            "crash" => {
                eprintln!("stub: going down");
                std::process::exit(3);
            }
            "big" => answer(&id, json!("x".repeat(2 << 20))),
            "noise" => {
                println!("starting up, please wait");
                answer(&id, json!({}));
            }
            "flood" => {
                for n in 0..1500 {
                    notify("$/log", json!({"level": "info", "message": n.to_string()}));
                }
                answer(&id, json!({}));
            }
            "bad" => refuse(&id, "invalid_params"),
            "continue" => {
                answer(&id, json!({}));
                notify("debug.stopped", json!({"reason": "step"}));
            }
            // One notification before the response and one after it.
            "around" => {
                notify("$/log", json!({"message": "before"}));
                answer(&id, json!({}));
                notify("$/log", json!({"message": "after"}));
            }
            "noise-after" => {
                answer(&id, json!({}));
                println!("lost the target");
            }
            "ask" => {
                send(&json!({"version": 1, "id": 77, "method": "analysis.info", "params": {}}));
                let reply = lines.next().and_then(Result::ok).unwrap_or_default();
                let reply: Value = serde_json::from_str(&reply).unwrap_or_default();
                answer(&id, reply);
            }
            _ => refuse(&id, "unsupported"),
        }
    }
    // A provider that does not exit when its input closes.
    if mode == "ignore-shutdown" {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

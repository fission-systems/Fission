//! A provider that misbehaves on request, for this crate's tests.
//!
//! The first argument chooses the handshake: `ok`, `v0`, `other-namespace`,
//! `silent-hello` or `ignore-shutdown`. After that, the method name chooses
//! the behaviour. `helper` is not a provider: it is what the `helper` method
//! starts, a process that lives on its own.

use std::io::{BufRead, Read, Write};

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

/// Write `message` for as long as anyone reads it. Many lines go out in one
/// write, so that the reader never catches up.
fn forever(message: &Value) {
    let lines = format!("{message}\n").repeat(500);
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    while out.write_all(lines.as_bytes()).is_ok() {}
}

/// Print a port and accept connections on it. One that sends `q` ends the
/// process; so does a minute.
fn helper() -> std::io::Result<()> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    println!("{}", listener.local_addr()?.port());
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(60));
        std::process::exit(0);
    });
    for connection in listener.incoming() {
        let mut byte = [0u8; 1];
        if matches!(connection?.read(&mut byte), Ok(1)) && byte == *b"q" {
            break;
        }
    }
    Ok(())
}

/// Start [`helper`] in another process and return its port.
fn start_helper() -> std::io::Result<u16> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(std::env::current_exe()?)
        .arg("helper")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut line = String::new();
    if let Some(stdout) = child.stdout.take() {
        std::io::BufReader::new(stdout).read_line(&mut line)?;
    }
    line.trim().parse().map_err(std::io::Error::other)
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
    if mode == "helper" {
        let _ = helper();
        return;
    }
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
            // Waits for as long as it is asked to, then has nothing.
            "debug.events.poll" => {
                let wait = params["timeout_ms"].as_u64().unwrap_or(0);
                std::thread::sleep(std::time::Duration::from_millis(wait));
                answer(&id, json!({"event": null}));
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
            // These two never answer.
            "stop-forever" => forever(
                &json!({"version": 1, "method": "debug.stopped", "params": {"reason": "step"}}),
            ),
            "ask-forever" => {
                forever(&json!({"version": 1, "id": 77, "method": "analysis.info", "params": {}}));
            }
            "helper" => match start_helper() {
                Ok(port) => answer(&id, json!(port)),
                Err(_) => refuse(&id, "target"),
            },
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

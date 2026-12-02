//! `kill_all_external_workers` is process-global, so it is exercised in a binary of its own
//! (nextest also runs every test in its own process): calling it from a shared test binary
//! would kill workers belonging to unrelated, concurrently running tests.

#![cfg(unix)]

use fission_plugin::security::SessionAuthorizer;
use fission_plugin::worker::{
    ExternalWorkerConfig, ExternalWorkerSession, HostOperation, HostOperationHandler, WorkerError,
    kill_all_external_workers,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct NullHandler;

impl HostOperationHandler for NullHandler {
    fn handle(&mut self, _op: &HostOperation) -> Result<serde_json::Value, String> {
        Ok(serde_json::Value::Null)
    }
}

#[test]
fn kill_all_external_workers_terminates_live_workers() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let script = tmp.path().join("hang.py");
    std::fs::write(
        &script,
        "import sys, time\nsys.stdin.readline()\ntime.sleep(60)\n",
    )
    .unwrap();

    let python = ["python3", "/usr/bin/python3"]
        .into_iter()
        .find(|c| {
            std::process::Command::new(c)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("python3 is required");
    let mut cfg = ExternalWorkerConfig::new("ext.hang", python);
    cfg.args = vec!["-B".into(), script.display().to_string()];
    cfg.working_dir = tmp.path().to_path_buf();
    // Far longer than the test: only the kill, not the timeout, may end the call.
    cfg.limits.request_timeout = Duration::from_secs(30);
    let mut session =
        ExternalWorkerSession::spawn(cfg, Arc::new(Mutex::new(SessionAuthorizer::new())))
            .expect("spawn");

    // Stand-in for a host signal handler firing while a request is in flight.
    let killer = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(300));
        kill_all_external_workers();
    });

    let started = Instant::now();
    let err = session
        .invoke("hang", serde_json::json!({}), &mut NullHandler)
        .expect_err("the worker was killed");
    killer.join().unwrap();

    assert!(matches!(err, WorkerError::Crashed(_)), "got {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "worker survived kill_all_external_workers()"
    );
}

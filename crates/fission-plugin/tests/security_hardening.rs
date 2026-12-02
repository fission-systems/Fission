//! Regression tests for the #1173 security review findings: origin canonicalization,
//! verified-artifact staging, write-deadline / queue bounds, process-group teardown,
//! executable pinning and worker confinement.

use fission_plugin::security::{
    CapabilitySet, PluginSecurityPolicy, PolicyError, SessionAuthorizer, compute_file_sha256,
};
use fission_plugin::worker::{
    ExternalWorkerConfig, ExternalWorkerSession, HostOperation, HostOperationHandler,
    OsConfinementReport, WorkerError,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------
// 1. Origin check must compare canonical paths only.
// ---------------------------------------------------------------------------------------

#[test]
fn origin_check_compares_canonical_paths_only() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    // Canonical base: on macOS `/var` is a symlink to `/private/var`, which would make the
    // raw spelling differ from the canonical root and hide the lexical-prefix bypass.
    let base = tmp.path().canonicalize().unwrap();
    let approved = base.join("approved");
    let outside = base.join("outside");
    fs::create_dir_all(approved.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let evil = outside.join("evil.dylib");
    fs::write(&evil, b"evil").unwrap();
    let good = approved.join("good.dylib");
    fs::write(&good, b"good").unwrap();

    // The only gate under this constructor is the origin check (no manifest, no digests).
    let policy = PluginSecurityPolicy::allow_trusted_native_without_manifest([&approved]);

    // Control: a real file inside the approved root, including a `..` that stays inside it.
    policy
        .authorize_native_load(&good, None)
        .expect("file inside approved root must load");
    policy
        .authorize_native_load(&approved.join("sub/../good.dylib"), None)
        .expect("`..` that stays inside the root is fine");

    // `..` lexically starts with the approved root but resolves outside it.
    let dotdot = approved.join("../outside/evil.dylib");
    assert!(
        matches!(
            policy.authorize_native_load(&dotdot, None),
            Err(PolicyError::UnapprovedOrigin(_))
        ),
        "approved/../outside/evil.dylib must be rejected"
    );

    // A symlink inside the approved root that points outside it.
    #[cfg(unix)]
    {
        let link = approved.join("link.dylib");
        std::os::unix::fs::symlink(&evil, &link).unwrap();
        assert!(
            matches!(
                policy.authorize_native_load(&link, None),
                Err(PolicyError::UnapprovedOrigin(_))
            ),
            "symlink escaping the approved root must be rejected"
        );
    }

    // A path that cannot be canonicalized fails closed instead of falling back to the
    // lexical spelling.
    assert!(matches!(
        policy.authorize_native_load(&approved.join("missing.dylib"), None),
        Err(PolicyError::ArtifactNotFound(_))
    ));
}

// ---------------------------------------------------------------------------------------
// 4a. The loaded bytes are exactly the hashed bytes.
// ---------------------------------------------------------------------------------------

#[test]
fn verified_artifact_is_a_private_copy_of_the_hashed_bytes() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let approved = tmp.path().join("approved");
    fs::create_dir_all(&approved).unwrap();
    let original = approved.join("plugin.dylib");
    fs::write(&original, b"verified-bytes").unwrap();
    let expected = compute_file_sha256(&original).unwrap();

    let policy = PluginSecurityPolicy::allow_trusted_native_without_manifest([&approved]);
    let verified = policy.authorize_native_load(&original, None).unwrap();
    assert_eq!(verified.sha256, expected);

    // Swap the original after verification (the TOCTOU window).
    fs::write(&original, b"swapped-after-check").unwrap();

    let staged = verified.staged_path().to_path_buf();
    assert_ne!(
        staged, original,
        "must load the copy, not the original path"
    );
    assert_eq!(fs::read(&staged).unwrap(), b"verified-bytes");
    assert_eq!(compute_file_sha256(&staged).unwrap(), expected);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(staged.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700, "staging dir must be private");
    }

    let dir = staged.parent().unwrap().to_path_buf();
    drop(verified);
    assert!(!dir.exists(), "staging dir is removed on drop");
}

// ---------------------------------------------------------------------------------------
// Worker harness
// ---------------------------------------------------------------------------------------

struct BigHandler(usize);

impl HostOperationHandler for BigHandler {
    fn handle(&mut self, _op: &HostOperation) -> Result<serde_json::Value, String> {
        Ok(serde_json::Value::String("a".repeat(self.0)))
    }
}

struct NullHandler;

impl HostOperationHandler for NullHandler {
    fn handle(&mut self, _op: &HostOperation) -> Result<serde_json::Value, String> {
        Ok(serde_json::Value::Null)
    }
}

fn find_python3() -> PathBuf {
    for candidate in ["python3", "/usr/bin/python3"] {
        if std::process::Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return PathBuf::from(candidate);
        }
    }
    panic!("python3 is required for external worker isolation integration tests");
}

fn python_worker(dir: &Path, name: &str, body: &str) -> ExternalWorkerConfig {
    let script = dir.join(name);
    fs::write(&script, body).unwrap();
    let mut cfg = ExternalWorkerConfig::new(format!("ext.{name}"), find_python3());
    cfg.args = vec!["-B".into(), script.display().to_string()];
    cfg.working_dir = dir.to_path_buf();
    cfg
}

fn authorizer() -> Arc<Mutex<SessionAuthorizer>> {
    Arc::new(Mutex::new(SessionAuthorizer::new()))
}

#[cfg(unix)]
fn pid_is_gone(pid: i32) -> bool {
    // SAFETY: signal 0 only probes for existence.
    let rc = unsafe { libc::kill(pid, 0) };
    rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(unix)]
fn wait_until_gone(pid: i32, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if pid_is_gone(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    pid_is_gone(pid)
}

// ---------------------------------------------------------------------------------------
// 2. A worker that never reads stdin must not block `invoke` past the request timeout.
// ---------------------------------------------------------------------------------------

/// Sends exactly one `host_call`, then sleeps without ever reading stdin again. The host's
/// reply is larger than a pipe buffer, so writing it blocks until the worker dies.
const STDIN_NEVER_DRAINED_WORKER_PY: &str = r#"
import json, sys, time
sys.stdin.readline()          # take the request, then never read stdin again
sys.stdout.write(json.dumps({"type": "host_call", "id": 1,
                             "operation": {"op": "read_analysis", "query": "q"}}) + "\n")
sys.stdout.flush()
time.sleep(60)
"#;

#[test]
fn stdin_write_is_bounded_by_the_request_timeout() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let mut cfg = python_worker(tmp.path(), "nodrain.py", STDIN_NEVER_DRAINED_WORKER_PY);
    cfg.capabilities = CapabilitySet::read_only();
    cfg.limits.request_timeout = Duration::from_millis(500);
    let mut session = ExternalWorkerSession::spawn(cfg, authorizer()).expect("spawn");

    let started = Instant::now();
    let err = session
        .invoke("go", serde_json::json!({}), &mut BigHandler(150_000))
        .expect_err("a worker that never reads stdin cannot answer");
    let elapsed = started.elapsed();

    assert_eq!(
        err,
        WorkerError::Timeout(Duration::from_millis(500)),
        "the blocked write must surface as the request timeout"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "invoke blocked for {elapsed:?} despite a 500ms request timeout"
    );
}

// ---------------------------------------------------------------------------------------
// 3. Grandchildren must not survive teardown or stall it.
// ---------------------------------------------------------------------------------------

#[cfg(unix)]
const GRANDCHILD_WORKER_PY: &str = r#"
import json, subprocess, sys, time

def reply(rid, result):
    sys.stdout.write(json.dumps({"type": "response", "id": rid, "ok": True, "result": result}) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    req = json.loads(raw)
    if req["method"] == "spawn_grandchild":
        # Inherits the worker's stdout pipe, so EOF never arrives while it lives.
        child = subprocess.Popen(["sleep", "30"])
        reply(req["id"], {"pid": child.pid})
    elif req["method"] == "spawn_escaped_grandchild":
        # Own session => own process group, so the host's group kill cannot reach it, and it
        # still holds the worker's stdout pipe open.
        child = subprocess.Popen(["sleep", "20"], start_new_session=True)
        reply(req["id"], {"pid": child.pid})
    elif req["method"] == "hang":
        time.sleep(60)
"#;

#[cfg(unix)]
fn grandchild_session(dir: &Path, timeout: Duration, method: &str) -> (ExternalWorkerSession, i32) {
    let mut cfg = python_worker(dir, "gc.py", GRANDCHILD_WORKER_PY);
    cfg.limits.request_timeout = timeout;
    // The probe worker has to fork `sleep`; the default NPROC=0 would (correctly) forbid it.
    cfg.limits.max_processes = None;
    let mut session = ExternalWorkerSession::spawn(cfg, authorizer()).expect("spawn");
    let res = session
        .invoke(method, serde_json::json!({}), &mut NullHandler)
        .expect("spawn grandchild");
    let pid = res["pid"].as_i64().expect("pid") as i32;
    assert!(
        !pid_is_gone(pid),
        "grandchild must be alive before teardown"
    );
    (session, pid)
}

#[cfg(unix)]
#[test]
fn timeout_kills_grandchildren_and_returns_promptly() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let (mut session, pid) =
        grandchild_session(tmp.path(), Duration::from_millis(300), "spawn_grandchild");

    let started = Instant::now();
    let err = session
        .invoke("hang", serde_json::json!({}), &mut NullHandler)
        .expect_err("hang must time out");
    let elapsed = started.elapsed();

    assert!(matches!(err, WorkerError::Timeout(_)), "got {err:?}");
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout teardown took {elapsed:?}; it waited on the grandchild's pipe"
    );
    assert!(
        wait_until_gone(pid, Duration::from_secs(5)),
        "grandchild {pid} survived the worker kill"
    );
}

#[cfg(unix)]
#[test]
fn cancel_and_drop_do_not_hang_on_grandchildren() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let (mut session, pid) =
        grandchild_session(tmp.path(), Duration::from_secs(5), "spawn_grandchild");

    let started = Instant::now();
    session.cancel();
    drop(session);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "cancel()/drop blocked on a long-lived grandchild"
    );
    assert!(
        wait_until_gone(pid, Duration::from_secs(5)),
        "grandchild {pid} survived cancel()"
    );
}

/// Kills the escaped grandchild even when an assertion fails, so a red test leaves no
/// stray `sleep` behind.
#[cfg(unix)]
struct KillOnDrop(i32);

#[cfg(unix)]
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        // SAFETY: SIGKILL to a pid this test spawned.
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

/// A descendant that called `setsid` escapes the group kill and keeps the worker's stdout
/// open. Teardown must still return within its grace period instead of waiting on it.
#[cfg(unix)]
#[test]
fn escaped_grandchild_cannot_stall_cancel() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let (mut session, pid) = grandchild_session(
        tmp.path(),
        Duration::from_secs(5),
        "spawn_escaped_grandchild",
    );
    let _guard = KillOnDrop(pid);

    let started = Instant::now();
    session.cancel();
    drop(session);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "cancel()/drop took {elapsed:?}: it waited for an escaped grandchild's pipe"
    );
    // Negative control: the group kill really did not reach it.
    assert!(
        !pid_is_gone(pid),
        "grandchild was expected to escape the group kill"
    );
}

#[cfg(unix)]
#[test]
fn escaped_grandchild_cannot_stall_timeout() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let (mut session, pid) = grandchild_session(
        tmp.path(),
        Duration::from_millis(300),
        "spawn_escaped_grandchild",
    );
    let _guard = KillOnDrop(pid);

    let started = Instant::now();
    let err = session
        .invoke("hang", serde_json::json!({}), &mut NullHandler)
        .expect_err("hang must time out");
    let elapsed = started.elapsed();
    assert!(matches!(err, WorkerError::Timeout(_)), "got {err:?}");
    assert!(
        elapsed < Duration::from_secs(3),
        "timeout teardown took {elapsed:?} with an escaped grandchild"
    );
}

// ---------------------------------------------------------------------------------------
// 4b. Executable pinning
// ---------------------------------------------------------------------------------------

#[cfg(unix)]
fn write_sh_worker(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("worker.sh");
    fs::write(
        &path,
        "#!/bin/sh\nread line\necho \"{\\\"type\\\":\\\"response\\\",\\\"id\\\":1,\\\"ok\\\":true,\\\"result\\\":{\\\"argv0\\\":\\\"$0\\\"}}\"\n",
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn pinned_executable_is_hash_checked_and_run_from_a_private_copy() {
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let exe = write_sh_worker(tmp.path());
    let digest = compute_file_sha256(&exe).unwrap();

    // Wrong digest: refused before anything runs.
    let mut bad = ExternalWorkerConfig::new("ext.pinned.bad", &exe);
    bad.executable_sha256 = Some("0".repeat(64));
    match ExternalWorkerSession::spawn(bad, authorizer()) {
        Err(WorkerError::SpawnFailed(msg)) => assert!(msg.contains("mismatch"), "{msg}"),
        Err(other) => panic!("unexpected error {other:?}"),
        Ok(_) => panic!("a digest mismatch must not spawn"),
    }

    // Malformed digest is rejected rather than ignored.
    let mut malformed = ExternalWorkerConfig::new("ext.pinned.malformed", &exe);
    malformed.executable_sha256 = Some("not-hex".into());
    assert!(matches!(
        ExternalWorkerSession::spawn(malformed, authorizer()),
        Err(WorkerError::SpawnFailed(_))
    ));

    // Correct digest: runs, and what ran is the staged copy, not the original path.
    let mut ok = ExternalWorkerConfig::new("ext.pinned.ok", &exe);
    ok.executable_sha256 = Some(digest);
    ok.working_dir = tmp.path().to_path_buf();
    let mut session = ExternalWorkerSession::spawn(ok, authorizer()).expect("spawn pinned");
    let res = session
        .invoke("ping", serde_json::json!({}), &mut NullHandler)
        .expect("invoke");
    let argv0 = res["argv0"].as_str().unwrap();
    assert!(argv0.contains("fission-plugin-"), "ran {argv0}");
    assert_ne!(Path::new(argv0), exe.as_path());
}

// ---------------------------------------------------------------------------------------
// 5. Confinement: RLIMIT_NPROC, inherited fds, honest report.
// ---------------------------------------------------------------------------------------

#[cfg(unix)]
const CONFINEMENT_WORKER_PY: &str = r#"
import json, os, sys

def reply(rid, result):
    sys.stdout.write(json.dumps({"type": "response", "id": rid, "ok": True, "result": result}) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    req = json.loads(raw)
    if req["method"] == "try_fork":
        try:
            pid = os.fork()
        except OSError as e:
            reply(req["id"], {"forked": False, "errno": e.errno})
        else:
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
            reply(req["id"], {"forked": True})
    elif req["method"] == "probe_fd":
        fd = req["params"]["fd"]
        try:
            os.fstat(fd)
            reply(req["id"], {"open": True})
        except OSError:
            reply(req["id"], {"open": False})
"#;

#[cfg(unix)]
fn is_root() -> bool {
    // SAFETY: `geteuid` has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(unix)]
#[test]
fn worker_cannot_fork_by_default() {
    if is_root() {
        eprintln!("skipping: RLIMIT_NPROC is not enforced for root");
        return;
    }
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let cfg = python_worker(tmp.path(), "conf.py", CONFINEMENT_WORKER_PY);
    let mut session = ExternalWorkerSession::spawn(cfg, authorizer()).expect("spawn");
    let res = session
        .invoke("try_fork", serde_json::json!({}), &mut NullHandler)
        .expect("invoke");
    assert_eq!(
        res["forked"], false,
        "RLIMIT_NPROC=0 must forbid fork: {res}"
    );
}

#[cfg(unix)]
#[test]
fn worker_does_not_inherit_unrelated_host_descriptors() {
    use std::ffi::CString;
    let tmp = fission_util::tempdir::tempdir().unwrap();
    let leaked_path = tmp.path().join("host-secret.txt");
    fs::write(&leaked_path, b"secret").unwrap();
    let c_path = CString::new(leaked_path.to_str().unwrap()).unwrap();
    // SAFETY: plain open(2) with no O_CLOEXEC, i.e. a descriptor a careless host could leak.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY) };
    assert!(fd > 2);
    // Negative control: the descriptor really is inheritable.
    // SAFETY: querying flags of a descriptor we own.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert_eq!(flags & libc::FD_CLOEXEC, 0);

    let cfg = python_worker(tmp.path(), "conf.py", CONFINEMENT_WORKER_PY);
    let mut session = ExternalWorkerSession::spawn(cfg, authorizer()).expect("spawn");
    let res = session
        .invoke(
            "probe_fd",
            serde_json::json!({ "fd": fd }),
            &mut NullHandler,
        )
        .expect("invoke");
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    assert_eq!(res["open"], false, "leaked host fd {fd} reached the worker");
}

#[test]
fn confinement_report_states_what_is_not_confined() {
    let report = OsConfinementReport::for_limits(&Default::default());
    let all = report.unsupported_protections.join("\n");
    assert!(all.contains("filesystem"), "{all}");
    assert!(all.contains("network"), "{all}");
    assert!(all.contains("resident-set-size"), "{all}");
    assert!(all.contains("address-space limit"), "{all}");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(
        report
            .enforced_rlimits
            .iter()
            .any(|l| l.starts_with("RLIMIT_NPROC=")),
        "{:?}",
        report.enforced_rlimits
    );
}

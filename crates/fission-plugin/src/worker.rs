//! Out-of-process external SDK worker runner with deny-by-default capability
//! authorization, bounded stdio JSON-RPC framing, timeouts, and honest OS
//! confinement reporting (#1173).

use crate::security::{
    AuthorizationError, CapabilitySet, GrantId, PluginCapability, PluginTrustTier,
    SessionAuthorizer, SessionId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

/// Resource and framing bounds enforced around an external worker process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExternalWorkerLimits {
    pub request_timeout: Duration,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub cpu_time_limit_secs: Option<u64>,
    pub max_open_files: Option<u64>,
    pub max_file_size_bytes: Option<u64>,
    /// `RLIMIT_AS` cap on the worker's address space. This is the only memory bound the host
    /// can enforce: `RLIMIT_RSS` is not honoured by the Linux or macOS kernels, so **no
    /// resident-set-size cap exists**. It defaults to `None` because address-space caps
    /// break runtimes that reserve large virtual ranges (Go, JVM, sanitizers); set it for
    /// workers known to tolerate it.
    pub address_space_limit_bytes: Option<u64>,
    /// `RLIMIT_NPROC` for the worker. `Some(0)` (the default) forbids `fork`/`clone`, which
    /// also forbids threads; raise it for workers that need them. Note that the kernel
    /// evaluates this against the user's total process count, and that it is not enforced
    /// for root or processes holding `CAP_SYS_RESOURCE`.
    pub max_processes: Option<u64>,
}

impl Default for ExternalWorkerLimits {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(5),
            max_request_bytes: 256 * 1024,
            max_response_bytes: 256 * 1024,
            cpu_time_limit_secs: Some(30),
            max_open_files: Some(128),
            max_file_size_bytes: Some(0),
            address_space_limit_bytes: None,
            max_processes: Some(0),
        }
    }
}

/// Explicit report of what confinement the host enforced (and what it could not).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsConfinementReport {
    pub platform: String,
    pub clean_environment: bool,
    pub stdio_only_transport: bool,
    pub enforced_rlimits: Vec<String>,
    pub kernel_sandbox_active: bool,
    pub unsupported_protections: Vec<String>,
}

impl OsConfinementReport {
    #[must_use]
    pub fn for_limits(limits: &ExternalWorkerLimits) -> Self {
        #[allow(unused_mut)]
        let mut enforced_rlimits = Vec::new();
        #[cfg(unix)]
        {
            if let Some(cpu) = limits.cpu_time_limit_secs {
                enforced_rlimits.push(format!("RLIMIT_CPU={cpu}s"));
            }
            if let Some(nofile) = limits.max_open_files {
                enforced_rlimits.push(format!("RLIMIT_NOFILE={nofile}"));
            }
            if let Some(fsize) = limits.max_file_size_bytes {
                enforced_rlimits.push(format!("RLIMIT_FSIZE={fsize}"));
            }
            if let Some(as_bytes) = limits.address_space_limit_bytes {
                enforced_rlimits.push(format!("RLIMIT_AS={as_bytes}"));
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            if let Some(nproc) = limits.max_processes {
                enforced_rlimits.push(format!("RLIMIT_NPROC={nproc}"));
            }
        }
        #[cfg(not(unix))]
        let _ = limits;

        let mut unsupported_protections = vec![
            "kernel mandatory access control sandbox (seccomp/Landlock/Seatbelt) not active"
                .to_string(),
        ];
        unsupported_protections.push(
            "filesystem confinement not active: the worker can read/write anything its user can \
             (RLIMIT_FSIZE only bounds the size of files it writes)"
                .into(),
        );
        unsupported_protections
            .push("network confinement not active: the worker may open sockets".into());
        unsupported_protections.push(
            "no resident-set-size cap: RLIMIT_RSS is not enforced by the OS; \
             only RLIMIT_AS (address_space_limit_bytes) bounds memory"
                .into(),
        );
        if limits.address_space_limit_bytes.is_none() {
            unsupported_protections
                .push("address-space limit (RLIMIT_AS) not set: memory is unbounded".into());
        }
        if !cfg!(unix) {
            unsupported_protections.push(
                "POSIX setrlimit, inherited-fd closing and process-group kill unavailable on this OS"
                    .into(),
            );
        }

        Self {
            platform: std::env::consts::OS.to_string(),
            clean_environment: true,
            stdio_only_transport: true,
            enforced_rlimits,
            kernel_sandbox_active: false,
            unsupported_protections,
        }
    }
}

/// Launch configuration for an isolated external worker.
#[derive(Debug, Clone)]
pub struct ExternalWorkerConfig {
    pub plugin_id: String,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub allowed_env: BTreeMap<String, String>,
    pub capabilities: CapabilitySet,
    pub limits: ExternalWorkerLimits,
    /// If `true`, fail closed when kernel-level MAC sandboxing is unavailable.
    pub require_kernel_sandbox: bool,
    /// Expected SHA-256 (hex) of `executable`. When set, the host reads the file once,
    /// verifies the digest and runs a private `0500` copy of exactly those bytes, so the
    /// file cannot be swapped between verification and `exec`. `executable` must then be
    /// an existing path (not a bare name resolved via `PATH`). When `None` the executable
    /// is trusted as an operator-supplied path and is **not** integrity-checked.
    pub executable_sha256: Option<String>,
}

impl ExternalWorkerConfig {
    #[must_use]
    pub fn new(plugin_id: impl Into<String>, executable: impl Into<PathBuf>) -> Self {
        let executable = executable.into();
        let working_dir = executable
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            plugin_id: plugin_id.into(),
            executable,
            args: Vec::new(),
            working_dir,
            allowed_env: BTreeMap::new(),
            capabilities: CapabilitySet::none(),
            limits: ExternalWorkerLimits::default(),
            require_kernel_sandbox: false,
            executable_sha256: None,
        }
    }
}

use std::path::Path;

/// Structured host operation requested by an external worker over stdio RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostOperation {
    ReadAnalysis { query: String },
    EditProject { target: String, value: String },
    MutateLiveExecution { action: String, address: u64 },
}

impl HostOperation {
    #[must_use]
    pub const fn required_capability(&self) -> PluginCapability {
        match self {
            Self::ReadAnalysis { .. } => PluginCapability::ReadAnalysis,
            Self::EditProject { .. } => PluginCapability::EditProject,
            Self::MutateLiveExecution { .. } => PluginCapability::MutateLiveExecution,
        }
    }
}

/// Host handler invoked only after [`SessionAuthorizer`] authorizes the request.
pub trait HostOperationHandler {
    fn handle(&mut self, op: &HostOperation) -> Result<serde_json::Value, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerError {
    UnsupportedIsolation(String),
    SpawnFailed(String),
    PayloadTooLarge { limit: usize, actual: usize },
    Timeout(Duration),
    Cancelled,
    Crashed(String),
    ProtocolError(String),
    WorkerReturnedError(String),
    Authorization(AuthorizationError),
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedIsolation(msg) => write!(f, "unsupported OS isolation: {msg}"),
            Self::SpawnFailed(msg) => write!(f, "failed to spawn external worker: {msg}"),
            Self::PayloadTooLarge { limit, actual } => write!(
                f,
                "worker IPC payload ({actual} bytes) exceeded limit ({limit} bytes)"
            ),
            Self::Timeout(dur) => write!(f, "worker request timed out after {dur:?}"),
            Self::Cancelled => write!(f, "worker session cancelled"),
            Self::Crashed(msg) => write!(f, "external worker terminated unexpectedly: {msg}"),
            Self::ProtocolError(msg) => write!(f, "external worker protocol error: {msg}"),
            Self::WorkerReturnedError(msg) => write!(f, "external worker error: {msg}"),
            Self::Authorization(err) => write!(f, "authorization error: {err}"),
        }
    }
}

impl std::error::Error for WorkerError {}

#[derive(Serialize)]
struct HostRequestEnvelope<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    id: u64,
    session_id: u64,
    method: &'a str,
    params: &'a serde_json::Value,
}

#[derive(Serialize)]
struct HostResultEnvelope<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WorkerMessage {
    HostCall {
        id: u64,
        #[serde(default)]
        claimed_session: Option<u64>,
        operation: HostOperation,
    },
    Response {
        id: u64,
        ok: bool,
        #[serde(default)]
        result: Option<serde_json::Value>,
        #[serde(default)]
        error: Option<String>,
    },
}

enum ReaderEvent {
    Line(String),
    PayloadTooLarge(usize),
    Eof,
    IoError(String),
}

/// Maximum number of parsed worker lines buffered between the reader thread and `invoke`.
/// Together with `max_response_bytes` this bounds host memory used by a flooding worker.
const READER_QUEUE_CAPACITY: usize = 32;

/// Queue `event` without ever blocking or growing the queue. Returns `false` when the
/// reader should stop (queue full -> `overflow` is raised, or the consumer is gone).
fn push_event(tx: &SyncSender<ReaderEvent>, overflow: &AtomicBool, event: ReaderEvent) -> bool {
    match tx.try_send(event) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            overflow.store(true, Ordering::SeqCst);
            false
        }
        Err(TrySendError::Disconnected(_)) => false,
    }
}

fn spawn_bounded_reader(
    mut stdout: ChildStdout,
    max_line_bytes: usize,
    capacity: usize,
) -> (Receiver<ReaderEvent>, JoinHandle<()>, Arc<AtomicBool>) {
    let (tx, rx) = mpsc::sync_channel(capacity);
    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_flag = Arc::clone(&overflow);
    let handle = std::thread::spawn(move || {
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => {
                    if !buf.is_empty() {
                        if buf.len() > max_line_bytes {
                            let _ = push_event(
                                &tx,
                                &overflow_flag,
                                ReaderEvent::PayloadTooLarge(buf.len()),
                            );
                        } else if let Ok(line) = String::from_utf8(std::mem::take(&mut buf)) {
                            let _ = push_event(&tx, &overflow_flag, ReaderEvent::Line(line));
                        } else {
                            let _ = push_event(
                                &tx,
                                &overflow_flag,
                                ReaderEvent::IoError("non-UTF-8 worker output".into()),
                            );
                        }
                    }
                    let _ = push_event(&tx, &overflow_flag, ReaderEvent::Eof);
                    break;
                }
                Ok(n) => {
                    for &b in &chunk[..n] {
                        if b == b'\n' {
                            let line_bytes = std::mem::take(&mut buf);
                            match String::from_utf8(line_bytes) {
                                Ok(line) => {
                                    if !push_event(&tx, &overflow_flag, ReaderEvent::Line(line)) {
                                        return;
                                    }
                                }
                                Err(_) => {
                                    let _ = push_event(
                                        &tx,
                                        &overflow_flag,
                                        ReaderEvent::IoError("non-UTF-8 worker output".into()),
                                    );
                                    return;
                                }
                            }
                        } else {
                            if buf.len() >= max_line_bytes {
                                let _ = push_event(
                                    &tx,
                                    &overflow_flag,
                                    ReaderEvent::PayloadTooLarge(buf.len() + 1),
                                );
                                return;
                            }
                            buf.push(b);
                        }
                    }
                }
                Err(err) => {
                    let _ = push_event(&tx, &overflow_flag, ReaderEvent::IoError(err.to_string()));
                    break;
                }
            }
        }
    });
    (rx, handle, overflow)
}

/// One framed request line handed to the writer thread together with its completion ack.
struct WriteJob {
    bytes: Vec<u8>,
    ack: SyncSender<std::io::Result<()>>,
}

/// Writes happen on their own thread so that a worker that never reads its stdin can only
/// stall that thread, never `invoke` (which waits on the ack under the request deadline).
fn spawn_writer(mut stdin: ChildStdin) -> (SyncSender<WriteJob>, JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel::<WriteJob>(1);
    let handle = std::thread::spawn(move || {
        while let Ok(job) = rx.recv() {
            let result = stdin.write_all(&job.bytes).and_then(|()| stdin.flush());
            let failed = result.is_err();
            let _ = job.ack.send(result);
            if failed {
                break;
            }
        }
    });
    (tx, handle)
}

/// How long teardown waits for helper threads after the process tree has been killed.
const THREAD_JOIN_GRACE: Duration = Duration::from_millis(500);

/// Join `handle` unless it is still running after `grace`; then detach it. A thread can
/// outlive the kill only if something escaped the process group and keeps a pipe open,
/// and it exits on its own as soon as that pipe closes.
fn join_with_grace(handle: JoinHandle<()>, grace: Duration) {
    let deadline = Instant::now() + grace;
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = handle.join();
}

/// Upper bound on concurrently live workers tracked for [`kill_all_external_workers`].
#[cfg(unix)]
const MAX_TRACKED_WORKERS: usize = 256;

/// Process-group ids of live workers. Fixed-size and lock-free on purpose so that
/// [`kill_all_external_workers`] is safe to call from a signal handler.
#[cfg(unix)]
static LIVE_WORKER_GROUPS: [std::sync::atomic::AtomicI32; MAX_TRACKED_WORKERS] =
    [const { std::sync::atomic::AtomicI32::new(0) }; MAX_TRACKED_WORKERS];

#[cfg(unix)]
fn register_worker_group(pgid: i32) -> Option<usize> {
    LIVE_WORKER_GROUPS.iter().position(|slot| {
        slot.compare_exchange(0, pgid, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    })
}

#[cfg(unix)]
fn unregister_worker_group(slot: usize) {
    LIVE_WORKER_GROUPS[slot].store(0, Ordering::SeqCst);
}

/// `SIGKILL` the process group of every live external worker.
///
/// Workers lead their own process group, so a terminal `Ctrl-C` (which signals only the
/// host's foreground group) no longer reaches them, and a host that dies on a signal never
/// runs `Drop`. A host that embeds [`ExternalWorkerSession`] should call this from its
/// `SIGINT`/`SIGTERM` handler (or any shutdown hook that may be skipped) before exiting.
///
/// It only loads atomics and calls `kill(2)`, so it is async-signal-safe. It is a no-op on
/// non-Unix platforms. No library signal handler is installed on the host's behalf.
pub fn kill_all_external_workers() {
    #[cfg(unix)]
    for slot in &LIVE_WORKER_GROUPS {
        let pgid = slot.load(Ordering::SeqCst);
        if pgid > 0 {
            // SAFETY: `kill(2)` on a process group registered by this module; slots are
            // cleared before the leader is reaped, so the id cannot have been recycled.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
}

/// Kill the worker and every process still in its process group.
fn kill_process_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        // The worker is spawned as leader of its own process group (`process_group(0)`),
        // so `-pid` addresses it and all descendants that did not call `setsid`/`setpgid`.
        // This must happen before `wait()` reaps the leader and frees the pid.
        if let Ok(pid) = i32::try_from(child.id())
            && pid > 0
        {
            // SAFETY: plain `kill(2)` on a process group we created.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
}

#[cfg(unix)]
unsafe fn apply_rlimit(resource: libc::c_int, soft: u64) -> std::io::Result<()> {
    // SAFETY: Caller invokes this inside `pre_exec`; `getrlimit`/`setrlimit` are
    // async-signal-safe and `cur` is initialized cleanly by `getrlimit` on success.
    unsafe {
        let mut cur: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(resource as _, &mut cur) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let target = (soft as libc::rlim_t).min(cur.rlim_max);
        let lim = libc::rlimit {
            rlim_cur: target,
            rlim_max: target,
        };
        if libc::setrlimit(resource as _, &lim) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Mark every inherited descriptor above stderr close-on-exec so the worker cannot reach
/// files, sockets or pipes the host happened to leave open without `O_CLOEXEC`.
///
/// Marking (rather than closing) leaves std's own exec-error reporting pipe usable.
#[cfg(unix)]
unsafe fn mark_inherited_fds_cloexec() {
    // SAFETY: only async-signal-safe syscalls (`close_range`, `getrlimit`, `fcntl`).
    unsafe {
        #[cfg(target_os = "linux")]
        {
            // CLOSE_RANGE_CLOEXEC (Linux >= 5.11); falls through to the loop on failure.
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) == 0 {
                return;
            }
        }
        let mut cur: libc::rlimit = std::mem::zeroed();
        let max_fd = if libc::getrlimit(libc::RLIMIT_NOFILE as _, &mut cur) == 0 {
            (cur.rlim_cur as u64).min(65_536)
        } else {
            1024
        };
        let mut fd = 3;
        while (fd as u64) < max_fd {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
            fd += 1;
        }
    }
}

/// Active host-controlled session for one [`PluginTrustTier::IsolatedExternalWorker`].
///
/// Dropping or cancelling the session immediately revokes its [`SessionId`] grants
/// and terminates and reaps the child worker process.
pub struct ExternalWorkerSession {
    session_id: SessionId,
    grant_id: GrantId,
    authorizer: Arc<Mutex<SessionAuthorizer>>,
    child: Option<Child>,
    writer_tx: Option<SyncSender<WriteJob>>,
    writer_thread: Option<JoinHandle<()>>,
    rx: Receiver<ReaderEvent>,
    reader_overflow: Arc<AtomicBool>,
    reader_thread: Option<JoinHandle<()>>,
    #[cfg(unix)]
    registry_slot: Option<usize>,
    /// Private copy of the verified executable (kept until the worker is gone).
    _staged_executable: Option<crate::security::StagedArtifact>,
    limits: ExternalWorkerLimits,
    confinement: OsConfinementReport,
    next_request_id: u64,
    cancelled: bool,
}

impl ExternalWorkerSession {
    pub fn spawn(
        config: ExternalWorkerConfig,
        authorizer: Arc<Mutex<SessionAuthorizer>>,
    ) -> Result<Self, WorkerError> {
        let confinement = OsConfinementReport::for_limits(&config.limits);
        if config.require_kernel_sandbox && !confinement.kernel_sandbox_active {
            return Err(WorkerError::UnsupportedIsolation(
                confinement.unsupported_protections.join("; "),
            ));
        }

        // Verify (and pin) the executable before any grant exists, so a failure leaves
        // nothing to revoke. The worker runs the private copy of the hashed bytes.
        let (staged_executable, exec_path) = match &config.executable_sha256 {
            Some(expected) => {
                let expected = expected.trim().to_ascii_lowercase();
                if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(WorkerError::SpawnFailed(
                        "executable_sha256 must be 64 hex characters".into(),
                    ));
                }
                let canonical = std::fs::canonicalize(&config.executable).map_err(|e| {
                    WorkerError::SpawnFailed(format!(
                        "cannot resolve worker executable {}: {e}",
                        config.executable.display()
                    ))
                })?;
                let (staged, actual) = crate::security::stage_and_hash(&canonical, true)
                    .map_err(|e| WorkerError::SpawnFailed(e.to_string()))?;
                if actual != expected {
                    return Err(WorkerError::SpawnFailed(format!(
                        "worker executable SHA-256 mismatch (expected {expected}, actual {actual})"
                    )));
                }
                let path = staged.path().to_path_buf();
                (Some(staged), path)
            }
            None => (None, config.executable.clone()),
        };

        let (session_id, grant_id) = {
            let mut auth = authorizer
                .lock()
                .map_err(|_| WorkerError::Crashed("authorizer lock poisoned".into()))?;
            let sid = auth.new_session();
            let gid = auth
                .issue_grant(
                    sid,
                    config.plugin_id.clone(),
                    PluginTrustTier::IsolatedExternalWorker,
                    config.capabilities.clone(),
                )
                .map_err(WorkerError::Authorization)?;
            (sid, gid)
        };

        let mut cmd = Command::new(&exec_path);
        cmd.args(&config.args)
            .current_dir(&config.working_dir)
            .env_clear()
            .envs(&config.allowed_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(unix)]
        {
            // Own process group: lets teardown kill the whole tree, not just the leader.
            cmd.process_group(0);
            let limits = config.limits.clone();
            // SAFETY: only async-signal-safe `getrlimit`/`setrlimit` syscalls execute pre-exec.
            unsafe {
                cmd.pre_exec(move || {
                    // Before RLIMIT_NOFILE is lowered, so the sweep sees the real range.
                    mark_inherited_fds_cloexec();
                    if let Some(cpu) = limits.cpu_time_limit_secs {
                        apply_rlimit(libc::RLIMIT_CPU as _, cpu)?;
                    }
                    if let Some(nofile) = limits.max_open_files {
                        apply_rlimit(libc::RLIMIT_NOFILE as _, nofile)?;
                    }
                    if let Some(fsize) = limits.max_file_size_bytes {
                        apply_rlimit(libc::RLIMIT_FSIZE as _, fsize)?;
                    }
                    if let Some(as_bytes) = limits.address_space_limit_bytes {
                        apply_rlimit(libc::RLIMIT_AS as _, as_bytes)?;
                    }
                    #[cfg(any(
                        target_os = "linux",
                        target_os = "android",
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "netbsd",
                        target_os = "dragonfly"
                    ))]
                    if let Some(nproc) = limits.max_processes {
                        apply_rlimit(libc::RLIMIT_NPROC as _, nproc)?;
                    }
                    Ok(())
                });
            }
        }

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                if let Ok(mut auth) = authorizer.lock() {
                    auth.revoke_session(session_id);
                }
                return Err(WorkerError::SpawnFailed(err.to_string()));
            }
        };

        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            kill_process_tree(&mut child);
            let _ = child.wait();
            if let Ok(mut auth) = authorizer.lock() {
                auth.revoke_session(session_id);
            }
            return Err(WorkerError::SpawnFailed("worker stdio pipe missing".into()));
        };

        #[cfg(unix)]
        let registry_slot = {
            let pgid = i32::try_from(child.id()).unwrap_or(0);
            match (pgid > 0).then(|| register_worker_group(pgid)).flatten() {
                Some(slot) => Some(slot),
                None => {
                    kill_process_tree(&mut child);
                    let _ = child.wait();
                    if let Ok(mut auth) = authorizer.lock() {
                        auth.revoke_session(session_id);
                    }
                    return Err(WorkerError::SpawnFailed(format!(
                        "cannot track worker (more than {MAX_TRACKED_WORKERS} live workers)"
                    )));
                }
            }
        };

        let (rx, reader_thread, reader_overflow) = spawn_bounded_reader(
            stdout,
            config.limits.max_response_bytes,
            READER_QUEUE_CAPACITY,
        );
        let (writer_tx, writer_thread) = spawn_writer(stdin);

        Ok(Self {
            session_id,
            grant_id,
            authorizer,
            child: Some(child),
            writer_tx: Some(writer_tx),
            writer_thread: Some(writer_thread),
            rx,
            reader_overflow,
            reader_thread: Some(reader_thread),
            #[cfg(unix)]
            registry_slot,
            _staged_executable: staged_executable,
            limits: config.limits,
            confinement,
            next_request_id: 1,
            cancelled: false,
        })
    }

    #[must_use]
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    #[must_use]
    pub fn grant_id(&self) -> GrantId {
        self.grant_id
    }

    #[must_use]
    pub fn confinement_report(&self) -> &OsConfinementReport {
        &self.confinement
    }

    /// Terminate the worker process immediately and revoke all session capability grants.
    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.terminate_and_revoke();
    }

    fn terminate_and_revoke(&mut self) {
        if let Ok(mut auth) = self.authorizer.lock() {
            auth.revoke_session(self.session_id);
        }
        drop(self.writer_tx.take());
        if let Some(mut child) = self.child.take() {
            kill_process_tree(&mut child);
            // Unregister before reaping so a recycled pgid is never signalled.
            #[cfg(unix)]
            if let Some(slot) = self.registry_slot.take() {
                unregister_worker_group(slot);
            }
            let _ = child.wait();
        }
        // The process tree is gone, so both pipes normally close and the helper threads
        // finish at once. Never wait on them unboundedly: a descendant that escaped the
        // process group could keep a pipe open and would otherwise hang cancel()/Drop.
        if let Some(handle) = self.writer_thread.take() {
            join_with_grace(handle, THREAD_JOIN_GRACE);
        }
        if let Some(handle) = self.reader_thread.take() {
            join_with_grace(handle, THREAD_JOIN_GRACE);
        }
    }

    /// Frame `payload` and hand it to the writer thread, waiting for completion only until
    /// `deadline`. A worker that never drains its stdin therefore surfaces as a timeout
    /// instead of blocking the host.
    fn write_json_line<T: Serialize>(
        &mut self,
        payload: &T,
        deadline: Instant,
    ) -> Result<(), WorkerError> {
        let mut line =
            serde_json::to_vec(payload).map_err(|e| WorkerError::ProtocolError(e.to_string()))?;
        line.push(b'\n');
        if line.len() > self.limits.max_request_bytes {
            return Err(WorkerError::PayloadTooLarge {
                limit: self.limits.max_request_bytes,
                actual: line.len(),
            });
        }
        let writer = self
            .writer_tx
            .as_ref()
            .ok_or_else(|| WorkerError::Crashed("worker stdin closed".into()))?;
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        match writer.try_send(WriteJob {
            bytes: line,
            ack: ack_tx,
        }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return Err(WorkerError::Timeout(self.limits.request_timeout));
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err(WorkerError::Crashed("worker stdin closed".into()));
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match ack_rx.recv_timeout(remaining) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(WorkerError::Crashed(e.to_string())),
            Err(RecvTimeoutError::Timeout) => {
                Err(WorkerError::Timeout(self.limits.request_timeout))
            }
            Err(RecvTimeoutError::Disconnected) => {
                Err(WorkerError::Crashed("worker stdin writer stopped".into()))
            }
        }
    }

    /// Invoke one bounded RPC method and mediate any nested host callbacks against
    /// this session's active capability grant.
    pub fn invoke(
        &mut self,
        method: &str,
        params: serde_json::Value,
        handler: &mut dyn HostOperationHandler,
    ) -> Result<serde_json::Value, WorkerError> {
        if self.cancelled {
            return Err(WorkerError::Cancelled);
        }
        if self.child.is_none() {
            return Err(WorkerError::Crashed(
                "worker process already stopped".into(),
            ));
        }

        let deadline = Instant::now() + self.limits.request_timeout;
        let req_id = self.next_request_id;
        self.next_request_id += 1;

        let req = HostRequestEnvelope {
            kind: "request",
            id: req_id,
            session_id: self.session_id.0,
            method,
            params: &params,
        };
        if let Err(err) = self.write_json_line(&req, deadline) {
            self.terminate_and_revoke();
            return Err(err);
        }

        loop {
            let now = Instant::now();
            let Some(remaining) = deadline.checked_duration_since(now) else {
                self.terminate_and_revoke();
                return Err(WorkerError::Timeout(self.limits.request_timeout));
            };

            match self.rx.recv_timeout(remaining) {
                Ok(ReaderEvent::PayloadTooLarge(actual)) => {
                    self.terminate_and_revoke();
                    return Err(WorkerError::PayloadTooLarge {
                        limit: self.limits.max_response_bytes,
                        actual,
                    });
                }
                Ok(ReaderEvent::Eof) => {
                    self.terminate_and_revoke();
                    return Err(WorkerError::Crashed(
                        "worker closed stdout before response".into(),
                    ));
                }
                Ok(ReaderEvent::IoError(msg)) => {
                    self.terminate_and_revoke();
                    return Err(WorkerError::Crashed(msg));
                }
                Ok(ReaderEvent::Line(line)) => {
                    let msg: WorkerMessage = serde_json::from_str(&line).map_err(|e| {
                        self.terminate_and_revoke();
                        WorkerError::ProtocolError(format!("invalid JSON from worker: {e}"))
                    })?;
                    match msg {
                        WorkerMessage::HostCall {
                            id,
                            claimed_session,
                            operation,
                        } => {
                            let effective_session =
                                claimed_session.map(SessionId).unwrap_or(self.session_id);
                            let auth_res = self
                                .authorizer
                                .lock()
                                .map_err(|_| WorkerError::Crashed("authorizer poisoned".into()))?
                                .authorize(
                                    self.grant_id,
                                    effective_session,
                                    operation.required_capability(),
                                );

                            let reply = match auth_res {
                                Ok(()) => match handler.handle(&operation) {
                                    Ok(value) => HostResultEnvelope {
                                        kind: "host_result",
                                        id,
                                        ok: true,
                                        result: Some(value),
                                        code: None,
                                        error: None,
                                    },
                                    Err(err) => HostResultEnvelope {
                                        kind: "host_result",
                                        id,
                                        ok: false,
                                        result: None,
                                        code: Some("handler_error"),
                                        error: Some(err),
                                    },
                                },
                                Err(auth_err) => HostResultEnvelope {
                                    kind: "host_result",
                                    id,
                                    ok: false,
                                    result: None,
                                    code: Some(auth_err.code()),
                                    error: Some(auth_err.to_string()),
                                },
                            };
                            if let Err(err) = self.write_json_line(&reply, deadline) {
                                self.terminate_and_revoke();
                                return Err(err);
                            }
                        }
                        WorkerMessage::Response {
                            id,
                            ok,
                            result,
                            error,
                        } => {
                            if id != req_id {
                                self.terminate_and_revoke();
                                return Err(WorkerError::ProtocolError(format!(
                                    "unexpected response id {id} (expected {req_id})"
                                )));
                            }
                            if ok {
                                return Ok(result.unwrap_or(serde_json::Value::Null));
                            }
                            return Err(WorkerError::WorkerReturnedError(
                                error.unwrap_or_else(|| "unspecified worker failure".into()),
                            ));
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.terminate_and_revoke();
                    return Err(WorkerError::Timeout(self.limits.request_timeout));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let overflowed = self.reader_overflow.load(Ordering::SeqCst);
                    self.terminate_and_revoke();
                    if overflowed {
                        return Err(WorkerError::ProtocolError(format!(
                            "worker flooded stdout faster than the host consumed it \
                             (more than {READER_QUEUE_CAPACITY} unread lines)"
                        )));
                    }
                    return Err(WorkerError::Crashed(
                        "worker reader thread disconnected".into(),
                    ));
                }
            }
        }
    }
}

impl Drop for ExternalWorkerSession {
    fn drop(&mut self) {
        self.terminate_and_revoke();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A worker that floods stdout while the host is not consuming must hit the queue cap:
    /// the reader stops, flags overflow, and never buffers more than `capacity` lines.
    #[test]
    fn reader_queue_is_bounded_and_flags_overflow() {
        let mut flood = Command::new("yes")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn `yes`");
        let stdout = flood.stdout.take().unwrap();
        let (rx, handle, overflow) = spawn_bounded_reader(stdout, 1024, 4);

        let deadline = Instant::now() + Duration::from_secs(10);
        while !overflow.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "reader never reported overflow");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Stop the producer, then check nothing beyond the capacity was retained.
        kill_process_tree(&mut flood);
        let _ = flood.wait();
        join_with_grace(handle, Duration::from_secs(5));
        let queued = rx.try_iter().count();
        assert!(queued <= 4, "queue held {queued} events with capacity 4");
    }
}

//! One running provider: start, `hello`, requests, notifications and end.

use std::collections::VecDeque;
use std::fmt;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fission_plugin_protocol::{
    DEFAULT_MAX_FRAME_BYTES, Error, HelloParams, HelloV1Result, Limits, MAX_FRAME_BYTES_CEILING,
    NamespaceInfo, NamespaceRef, Notification, Outcome, Peer, Response, VERSION_V1, codes,
};
use fission_util::tempdir::{TempDir, tempdir};
use serde_json::{Value, json};

use crate::error::{ErrorClass, ProviderError};
use crate::framing::{Incoming, read_frames};
use crate::manifest::Manifest;
use crate::provenance::{Confinement, Provenance};

const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 10_000;
const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(600);
const NOTIFICATIONS_PER_SECOND: u32 = 1000;
const STDERR_RING_BYTES: usize = 64 * 1024;
const STDERR_SHOWN_BYTES: usize = 4 * 1024;

/// How long each step may take (RFC 0001 section 6.4).
#[derive(Debug, Clone)]
pub struct Timeouts {
    pub handshake: Duration,
    /// Overrides the manifest's `request_timeout_ms`.
    pub request: Option<Duration>,
    pub cancel_grace: Duration,
    pub shutdown_grace: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(5),
            request: None,
            cancel_grace: Duration::from_secs(1),
            shutdown_grace: Duration::from_secs(2),
        }
    }
}

/// What the host brings to a session.
#[derive(Debug, Clone)]
pub struct LaunchOptions {
    /// Providers keep their caches under `<cache_dir>/<id>`.
    pub cache_dir: PathBuf,
    /// The host's version, sent in `hello`.
    pub peer_version: String,
    /// The namespaces the host needs.
    pub wants: Vec<NamespaceRef>,
    pub timeouts: Timeouts,
    /// Bytes a provider may send over the whole session.
    pub max_total_bytes: u64,
}

/// Why a request has no result.
#[derive(Debug, Clone)]
pub enum CallError {
    /// The request was refused and the session goes on: the provider answered
    /// an error, or the request is larger than it accepts.
    Remote(Error),
    /// The provider broke or ran out of time.
    Broken(ProviderError),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remote(error) => write!(f, "{}: {}", error.code, error.message),
            Self::Broken(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CallError {}

/// Why waiting for a response ended.
enum Wait {
    Deadline,
    Broken(ProviderError),
}

/// The provider process, run as its manifest says: only the environment
/// variables it lists, in its scratch directory, with piped streams.
fn spawn(manifest: &Manifest, cache: &Path, scratch: &Path) -> std::io::Result<Child> {
    let mut command = Command::new(&manifest.exec.path);
    command.args(&manifest.exec.args).env_clear();
    for name in &manifest.permissions.env {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("PROVIDER_CACHE", cache)
        .env("PROVIDER_SCRATCH", scratch)
        .current_dir(scratch)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    own_process_group(&mut command);
    command.spawn()
}

/// The threads that move bytes between Fission and the provider.
struct Pipes {
    input: Sender<Vec<u8>>,
    output: Receiver<Incoming>,
    stderr: Arc<Mutex<VecDeque<u8>>>,
    stderr_done: Arc<AtomicBool>,
}

impl Pipes {
    fn attach(child: &mut Child, max_receive: usize, budget: u64) -> Self {
        let (input, frames) = mpsc::channel::<Vec<u8>>();
        let (sender, output) = mpsc::sync_channel(64);
        let stderr = Arc::new(Mutex::new(VecDeque::new()));
        let stderr_done = Arc::new(AtomicBool::new(false));
        if let Some(mut stdin) = child.stdin.take() {
            std::thread::spawn(move || {
                for frame in frames {
                    if stdin
                        .write_all(&frame)
                        .and_then(|()| stdin.flush())
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        if let Some(stdout) = child.stdout.take() {
            std::thread::spawn(move || {
                read_frames(BufReader::new(stdout), max_receive, budget, &sender);
            });
        }
        if let Some(pipe) = child.stderr.take() {
            let (ring, done) = (Arc::clone(&stderr), Arc::clone(&stderr_done));
            std::thread::spawn(move || keep_tail(pipe, &ring, &done));
        }
        Self {
            input,
            output,
            stderr,
            stderr_done,
        }
    }
}

/// How long a request may take: the host's override, else the manifest's
/// `request_timeout_ms`, never more than the ceiling.
fn request_timeout(manifest: &Manifest, options: &LaunchOptions) -> Duration {
    options
        .timeouts
        .request
        .unwrap_or_else(|| {
            Duration::from_millis(
                manifest
                    .limits
                    .request_timeout_ms
                    .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS),
            )
        })
        .min(MAX_REQUEST_TIMEOUT)
}

/// A provider that has answered `hello`. Dropping it kills the process;
/// [`Session::shutdown`] first lets it release what it holds.
pub struct Session {
    provider: String,
    child: Child,
    /// Frames for the writer thread; `None` once the input is closed.
    input: Option<Sender<Vec<u8>>>,
    output: Receiver<Incoming>,
    stderr: Arc<Mutex<VecDeque<u8>>>,
    stderr_done: Arc<AtomicBool>,
    next_id: u64,
    request_timeout: Duration,
    cancel_grace: Duration,
    shutdown_grace: Duration,
    /// The largest frame the provider accepts.
    max_send: usize,
    namespaces: Vec<NamespaceInfo>,
    notifications: VecDeque<Notification>,
    /// Start and size of the current one-second notification window.
    window: (Instant, u32),
    dead: bool,
    /// Why the process was stopped, repeated to every later call.
    first_failure: Option<ProviderError>,
    shut_down: bool,
    provenance: Provenance,
    _scratch: TempDir,
}

impl Session {
    /// Start the provider `manifest` describes and negotiate with it.
    pub fn start(manifest: &Manifest, options: &LaunchOptions) -> Result<Self, ProviderError> {
        let digest = manifest.verify_executable()?;
        let id = manifest.id.clone();
        let unavailable = |code, message| ProviderError::unavailable(&id, code, message);
        let io_error = |what: &str, error: std::io::Error| {
            unavailable(codes::TARGET, format!("cannot {what}: {error}"))
        };

        let scratch = tempdir().map_err(|e| io_error("create a scratch directory", e))?;
        let cache = options.cache_dir.join(&id);
        std::fs::create_dir_all(&cache).map_err(|e| io_error("create the cache directory", e))?;
        let max_receive = manifest
            .limits
            .max_frame_bytes
            .unwrap_or(DEFAULT_MAX_FRAME_BYTES)
            .min(MAX_FRAME_BYTES_CEILING);

        let mut child = spawn(manifest, &cache, scratch.path())
            .map_err(|e| io_error("start the provider", e))?;
        let pipes = Pipes::attach(&mut child, max_receive as usize, options.max_total_bytes);
        let mut session = Self {
            provider: id.clone(),
            child,
            input: Some(pipes.input),
            output: pipes.output,
            stderr: pipes.stderr,
            stderr_done: pipes.stderr_done,
            next_id: 0,
            request_timeout: request_timeout(manifest, options),
            cancel_grace: options.timeouts.cancel_grace,
            shutdown_grace: options.timeouts.shutdown_grace,
            max_send: DEFAULT_MAX_FRAME_BYTES as usize,
            namespaces: Vec::new(),
            notifications: VecDeque::new(),
            window: (Instant::now(), 0),
            dead: false,
            first_failure: None,
            shut_down: false,
            provenance: Provenance {
                provider: id,
                version: String::new(),
                sha256: digest,
                pinned: manifest.sha256.is_some(),
                confinement: Confinement::without_launcher(),
                notifications_dropped: 0,
            },
            _scratch: scratch,
        };
        session.handshake(manifest, options, max_receive)?;
        Ok(session)
    }

    fn handshake(
        &mut self,
        manifest: &Manifest,
        options: &LaunchOptions,
        max_receive: u32,
    ) -> Result<(), ProviderError> {
        let hello = self.hello(options, max_receive)?;
        self.check_hello(manifest, &hello)?;
        self.max_send = hello.limits.max_frame_bytes.min(MAX_FRAME_BYTES_CEILING) as usize;
        self.provenance.version = hello.peer.version;
        self.namespaces = hello.namespaces;
        Ok(())
    }

    /// Send `hello` and decode the answer. A provider that gives none is
    /// unavailable.
    fn hello(
        &mut self,
        options: &LaunchOptions,
        max_receive: u32,
    ) -> Result<HelloV1Result, ProviderError> {
        let mut params = HelloParams::new(
            Peer {
                name: "fission_cli".to_string(),
                version: options.peer_version.clone(),
            },
            options.wants.clone(),
        );
        params.limits = Limits {
            max_frame_bytes: max_receive,
            max_in_flight: 1,
        };
        let params = serde_json::to_value(params).map_err(|error| {
            self.unusable(
                codes::INVALID_PARAMS,
                format!("cannot encode hello: {error}"),
            )
        })?;
        let deadline = Instant::now() + options.timeouts.handshake;
        let id = self.send_request("hello", params);
        let outcome = match self.wait(id, deadline) {
            Ok(outcome) => outcome,
            Err(Wait::Deadline) => {
                return Err(self.unusable(
                    codes::TIMEOUT,
                    format!("no answer to hello within {:?}", options.timeouts.handshake),
                ));
            }
            Err(Wait::Broken(mut error)) => {
                error.class = ErrorClass::Unavailable;
                return Err(error);
            }
        };
        let result = match outcome {
            Outcome::Ok { result } => result,
            Outcome::Err { error } => {
                return Err(self.unusable(&error.code, format!("refused hello: {}", error.message)));
            }
        };
        serde_json::from_value(result).map_err(|error| {
            self.unusable(
                codes::INVALID_PARAMS,
                format!("invalid hello result: {error}"),
            )
        })
    }

    /// The answer must speak version 1 and serve what the manifest declares.
    fn check_hello(
        &mut self,
        manifest: &Manifest,
        hello: &HelloV1Result,
    ) -> Result<(), ProviderError> {
        if hello.protocol != VERSION_V1 {
            return Err(self.unusable(
                codes::VERSION_MISMATCH,
                format!("answered protocol version {}", hello.protocol),
            ));
        }
        let mut served: Vec<(&str, u32)> = hello
            .namespaces
            .iter()
            .map(|n| (n.name.as_str(), n.version))
            .collect();
        let mut declared: Vec<(&str, u32)> = manifest
            .namespaces
            .iter()
            .map(|n| (n.name.as_str(), n.version))
            .collect();
        served.sort_unstable();
        declared.sort_unstable();
        if served != declared {
            return Err(self.unusable(
                codes::INVALID_PARAMS,
                format!("serves {served:?}, but its manifest declares {declared:?}"),
            ));
        }
        Ok(())
    }

    /// The provider's id, as its manifest names it.
    pub fn id(&self) -> &str {
        &self.provider
    }

    /// The namespace as `hello` described it.
    pub fn namespace(&self, name: &str, version: u32) -> Option<&NamespaceInfo> {
        fission_plugin_protocol::find_namespace(&self.namespaces, name, version)
    }

    pub fn provenance(&self) -> Provenance {
        self.provenance.clone()
    }

    /// Send a request and wait for its result.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, CallError> {
        if self.dead || self.shut_down {
            return Err(CallError::Broken(self.gone()));
        }
        let frame = self.request_frame(method, params);
        if frame.len() > self.max_send {
            return Err(CallError::Remote(Error::new(
                codes::RESOURCE_EXHAUSTED,
                format!(
                    "`{method}` is {} bytes; the provider accepts {}",
                    frame.len(),
                    self.max_send
                ),
            )));
        }
        let id = self.next_id;
        self.next_id += 1;
        self.send(frame);
        match self.wait(id, Instant::now() + self.request_timeout) {
            Ok(Outcome::Ok { result }) => Ok(result),
            Ok(Outcome::Err { error }) => Err(CallError::Remote(error.normalized())),
            Err(Wait::Broken(error)) => Err(CallError::Broken(error)),
            Err(Wait::Deadline) => self.cancel(method, id),
        }
    }

    /// The deadline passed: ask the provider to stop, and kill it if it does
    /// not answer.
    fn cancel(&mut self, method: &str, id: u64) -> Result<Value, CallError> {
        let waited = self.request_timeout;
        self.send(line(&json!({
            "version": VERSION_V1, "method": "$/cancel", "params": {"id": id},
        })));
        let message = format!("`{method}` took longer than {waited:?}");
        match self.wait(id, Instant::now() + self.cancel_grace) {
            // A callee that cannot cancel finishes, and its result counts.
            Ok(Outcome::Ok { result }) => Ok(result),
            Ok(Outcome::Err { error }) if error.code != codes::CANCELLED => {
                Err(CallError::Remote(error.normalized()))
            }
            Ok(Outcome::Err { .. }) => {
                let error = self.failure(codes::TIMEOUT, message);
                Err(CallError::Broken(self.with_stderr(error)))
            }
            Err(Wait::Broken(error)) => Err(CallError::Broken(error)),
            Err(Wait::Deadline) => Err(CallError::Broken(
                self.kill(codes::TIMEOUT, format!("{message}; it was killed")),
            )),
        }
    }

    /// A notification read before the last response, without reading more.
    pub fn queued_notification(&mut self) -> Option<Notification> {
        self.notifications.pop_front()
    }

    /// The next notification, waiting up to `timeout` for one.
    pub fn next_notification(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Notification>, ProviderError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(notification) = self.notifications.pop_front() {
                return Ok(Some(notification));
            }
            if self.dead || self.shut_down {
                return Err(self.gone());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.receive(remaining) {
                Ok(None) => {}
                Ok(Some(response)) => {
                    return Err(self.kill(
                        codes::TRANSPORT,
                        format!("answered request {}, which is not outstanding", response.id),
                    ));
                }
                Err(Wait::Deadline) => return Ok(None),
                Err(Wait::Broken(error)) => return Err(error),
            }
        }
    }

    /// `$/shutdown`, close the input, wait, then kill. An error means the
    /// provider did not confirm that it released what it held.
    pub fn shutdown(&mut self) -> Result<(), CallError> {
        if self.shut_down {
            return Ok(());
        }
        self.shut_down = true;
        if self.dead {
            return Err(CallError::Broken(self.gone()));
        }
        let id = self.send_request("$/shutdown", json!({}));
        let answer = self.wait(id, Instant::now() + self.shutdown_grace);
        self.input = None;
        let exit_by = Instant::now() + self.shutdown_grace;
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < exit_by {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.reap();
        match answer {
            Ok(Outcome::Ok { .. }) => Ok(()),
            Ok(Outcome::Err { error }) => Err(CallError::Remote(error.normalized())),
            Err(Wait::Broken(error)) => Err(CallError::Broken(error)),
            Err(Wait::Deadline) => {
                let error = self.failure(
                    codes::TIMEOUT,
                    format!("no answer to $/shutdown within {:?}", self.shutdown_grace),
                );
                Err(CallError::Broken(self.with_stderr(error)))
            }
        }
    }

    fn request_frame(&self, method: &str, params: Value) -> Vec<u8> {
        line(&json!({
            "version": VERSION_V1, "id": self.next_id, "method": method, "params": params,
        }))
    }

    /// Send a request without checking the provider's frame limit: `hello`
    /// precedes it, and `$/shutdown` is tiny.
    fn send_request(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        let frame = self.request_frame(method, params);
        self.next_id += 1;
        self.send(frame);
        id
    }

    /// A send that fails shows as the end of the provider's output.
    fn send(&mut self, frame: Vec<u8>) {
        if let Some(input) = &self.input {
            let _ = input.send(frame);
        }
    }

    fn wait(&mut self, id: u64, deadline: Instant) -> Result<Outcome, Wait> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.receive(remaining)? {
                Some(response) if response.id == id => return Ok(response.outcome),
                Some(response) => {
                    return Err(Wait::Broken(self.kill(
                        codes::TRANSPORT,
                        format!("answered request {} instead of {id}", response.id),
                    )));
                }
                None if Instant::now() >= deadline => return Err(Wait::Deadline),
                None => {}
            }
        }
    }

    /// One message: `Some` for a response; notifications are queued and the
    /// provider's own requests refused.
    fn receive(&mut self, timeout: Duration) -> Result<Option<Response>, Wait> {
        let frame = match self.output.recv_timeout(timeout) {
            Ok(Incoming::Frame(frame)) => frame,
            Ok(Incoming::Oversized) => {
                return Err(Wait::Broken(
                    self.kill(codes::RESOURCE_EXHAUSTED, "sent a frame over the cap"),
                ));
            }
            Ok(Incoming::BudgetExceeded) => {
                return Err(Wait::Broken(self.kill(
                    codes::RESOURCE_EXHAUSTED,
                    "sent more than the session's byte budget",
                )));
            }
            Ok(Incoming::Closed(error)) => {
                let message = match error {
                    Some(error) => format!("its output failed: {error}"),
                    None => "closed its output".to_string(),
                };
                return Err(Wait::Broken(self.kill(codes::TRANSPORT, message)));
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(Wait::Broken(
                    self.kill(codes::TRANSPORT, "closed its output"),
                ));
            }
            Err(RecvTimeoutError::Timeout) => return Err(Wait::Deadline),
        };
        let violation = |session: &mut Self| {
            let start: String = String::from_utf8_lossy(&frame).chars().take(200).collect();
            Wait::Broken(session.kill(
                codes::TRANSPORT,
                format!("sent a line that is not a protocol message: {start}"),
            ))
        };
        let Ok(value) = serde_json::from_slice::<Value>(&frame) else {
            return Err(violation(self));
        };
        if value["version"] != json!(VERSION_V1) {
            return Err(violation(self));
        }
        if value.get("method").is_some() {
            if let Some(id) = value.get("id") {
                self.send(line(&json!({
                    "version": VERSION_V1,
                    "id": id,
                    "error": {"code": codes::UNSUPPORTED, "message": "Fission offers no namespace"},
                })));
                return Ok(None);
            }
            return match serde_json::from_value(value) {
                Ok(notification) => {
                    self.queue(notification);
                    Ok(None)
                }
                Err(_) => Err(violation(self)),
            };
        }
        if value.get("result").is_some() == value.get("error").is_some() {
            return Err(violation(self));
        }
        match serde_json::from_value(value) {
            Ok(response) => Ok(Some(response)),
            Err(_) => Err(violation(self)),
        }
    }

    fn queue(&mut self, notification: Notification) {
        if self.window.0.elapsed() >= Duration::from_secs(1) {
            self.window = (Instant::now(), 0);
        }
        self.window.1 = self.window.1.saturating_add(1);
        // A stop changes what the host believes about the target: never drop it.
        if self.window.1 > NOTIFICATIONS_PER_SECOND && notification.method != "debug.stopped" {
            self.provenance.notifications_dropped += 1;
        } else {
            self.notifications.push_back(notification);
        }
    }

    fn failure(&self, code: &str, message: impl Into<String>) -> ProviderError {
        ProviderError {
            provider: self.provider.clone(),
            class: ErrorClass::Failed,
            code: code.to_string(),
            message: message.into(),
            stderr_tail: String::new(),
        }
    }

    /// Later calls fail with `transport` (RFC 0001 section 6.4), and still
    /// say why the provider was stopped: the call that saw it may have been a
    /// poll whose error nobody kept.
    fn gone(&self) -> ProviderError {
        let mut error = self.failure(codes::TRANSPORT, "the provider is no longer running");
        if let Some(first) = &self.first_failure {
            error.message = format!("{}: {}", error.message, first.message);
            error.stderr_tail.clone_from(&first.stderr_tail);
        }
        error
    }

    /// A handshake that cannot be accepted: stop the process.
    fn unusable(&mut self, code: &str, message: impl Into<String>) -> ProviderError {
        let mut error = self.kill(code, message);
        error.class = ErrorClass::Unavailable;
        error
    }

    /// Stop the process and describe why, with the end of its stderr.
    fn kill(&mut self, code: &str, message: impl Into<String>) -> ProviderError {
        self.dead = true;
        self.input = None;
        self.reap();
        // The pipe closes with the process, unless something it started holds
        // it; do not wait long for that.
        let until = Instant::now() + Duration::from_millis(500);
        while !self.stderr_done.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        let error = self.failure(code, message);
        let error = self.with_stderr(error);
        self.first_failure.get_or_insert_with(|| error.clone());
        error
    }

    /// `error` with the last of what the provider wrote to stderr.
    fn with_stderr(&self, mut error: ProviderError) -> ProviderError {
        if let Ok(ring) = self.stderr.lock() {
            let skip = ring.len().saturating_sub(STDERR_SHOWN_BYTES);
            let tail: Vec<u8> = ring.iter().skip(skip).copied().collect();
            error.stderr_tail = String::from_utf8_lossy(&tail).into_owned();
        }
        error
    }

    fn reap(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.input = None;
        self.reap();
    }
}

fn line(value: &Value) -> Vec<u8> {
    let mut frame = value.to_string().into_bytes();
    frame.push(b'\n');
    frame
}

fn keep_tail(mut pipe: impl Read, ring: &Mutex<VecDeque<u8>>, done: &AtomicBool) {
    let mut chunk = [0u8; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                if let Ok(mut ring) = ring.lock() {
                    ring.extend(&chunk[..read]);
                    let excess = ring.len().saturating_sub(STDERR_RING_BYTES);
                    ring.drain(..excess);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    done.store(true, Ordering::Release);
}

/// Ctrl+C at the terminal must reach Fission only: the provider learns of it
/// from the end of its input, and can release the target first.
#[cfg(unix)]
fn own_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt as _;
    command.process_group(0);
}

#[cfg(windows)]
fn own_process_group(command: &mut Command) {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    command.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

#[cfg(not(any(unix, windows)))]
fn own_process_group(_command: &mut Command) {}

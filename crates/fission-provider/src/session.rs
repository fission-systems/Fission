//! One running provider: start, `hello`, requests, notifications and end.

use std::collections::VecDeque;
use std::fmt;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fission_plugin_protocol::{
    DEFAULT_MAX_FRAME_BYTES, Error, HelloParams, HelloV1Result, Limits, MAX_FRAME_BYTES_CEILING,
    NamespaceInfo, NamespaceRef, Notification, Outcome, Peer, Response, VERSION_V1, codes,
};
use fission_util::process_tree::ProcessTree;
use fission_util::tempdir::{TempDir, tempdir};
use serde_json::{Value, json};

use crate::error::{ErrorClass, ProviderError, printable};
use crate::framing::{Incoming, read_frames};
use crate::manifest::Manifest;
use crate::provenance::{Confinement, Provenance};

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// A `debug/1` provider waits up to 30 s for its target within one request,
/// and killing a debugger can end that target.
const DEFAULT_DEBUG_REQUEST_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(600);
const NOTIFICATIONS_PER_SECOND: u32 = 1000;
/// The most notifications a session keeps for a caller that reads none.
pub const MAX_QUEUED_NOTIFICATIONS: usize = 1024;
/// The most bytes of them, except that one notification always fits.
const MAX_QUEUED_BYTES: usize = 4 << 20;
/// Messages the reader thread holds for the session.
const RECEIVE_QUEUE: usize = 64;
/// Frames waiting for the provider to read its input. Fission has one request
/// in flight; the rest are refusals of the provider's own.
const SEND_QUEUE: usize = 1024;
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
            Self::Remote(error) => write!(
                f,
                "{}: {}",
                printable(&error.code),
                printable(&error.message)
            ),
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
fn spawn(manifest: &Manifest, cache: &Path, scratch: &Path) -> std::io::Result<ProcessTree> {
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
    // Ctrl+C at the terminal must reach Fission only: the provider learns of it
    // from the end of its input, and can release the target first.
    ProcessTree::spawn(&mut command)
}

/// The threads that move bytes between Fission and the provider.
struct Pipes {
    input: SyncSender<Vec<u8>>,
    output: Receiver<Incoming>,
    stderr: Arc<Mutex<VecDeque<u8>>>,
    stderr_done: Arc<AtomicBool>,
}

impl Pipes {
    fn attach(child: &mut ProcessTree, max_receive: usize, budget: u64) -> Self {
        let (input, frames) = mpsc::sync_channel::<Vec<u8>>(SEND_QUEUE);
        let (sender, output) = mpsc::sync_channel(RECEIVE_QUEUE);
        let (stdin, stdout, stderr_pipe) = child.take_pipes();
        let stderr = Arc::new(Mutex::new(VecDeque::new()));
        let stderr_done = Arc::new(AtomicBool::new(false));
        if let Some(mut stdin) = stdin {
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
        if let Some(stdout) = stdout {
            std::thread::spawn(move || {
                read_frames(BufReader::new(stdout), max_receive, budget, &sender);
            });
        }
        if let Some(pipe) = stderr_pipe {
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

/// How long `method` may take (RFC 0001 section 6.4): `configured`, which is
/// the host's override or the manifest's `request_timeout_ms`, else the
/// default of the namespace, never more than the ceiling.
fn request_deadline(configured: Option<Duration>, method: &str, params: &Value) -> Duration {
    let limit = configured.unwrap_or(if method.starts_with("debug.") {
        DEFAULT_DEBUG_REQUEST_TIMEOUT
    } else {
        DEFAULT_REQUEST_TIMEOUT
    });
    // A poll's `timeout_ms` is how long the provider waits for an event.
    let wait = match method {
        "debug.events.poll" => params["timeout_ms"].as_u64().unwrap_or(0),
        _ => 0,
    };
    limit
        .saturating_add(Duration::from_millis(wait))
        .min(MAX_REQUEST_TIMEOUT)
}

/// A provider that has answered `hello`. Dropping it kills the process and
/// what it started; [`Session::shutdown`] first lets it release what it holds.
pub struct Session {
    provider: String,
    child: ProcessTree,
    /// Frames for the writer thread; `None` once the input is closed.
    input: Option<SyncSender<Vec<u8>>>,
    output: Receiver<Incoming>,
    stderr: Arc<Mutex<VecDeque<u8>>>,
    stderr_done: Arc<AtomicBool>,
    next_id: u64,
    /// The deadline of every request, when the host or the manifest sets one.
    request_timeout: Option<Duration>,
    cancel_grace: Duration,
    shutdown_grace: Duration,
    /// The largest frame the provider accepts.
    max_send: usize,
    namespaces: Vec<NamespaceInfo>,
    /// Notifications nobody has taken yet, with the size of their frames.
    notifications: VecDeque<(Notification, usize)>,
    queued_bytes: usize,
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
            request_timeout: options.timeouts.request.or(manifest
                .limits
                .request_timeout_ms
                .map(Duration::from_millis)),
            cancel_grace: options.timeouts.cancel_grace,
            shutdown_grace: options.timeouts.shutdown_grace,
            max_send: DEFAULT_MAX_FRAME_BYTES as usize,
            namespaces: Vec::new(),
            notifications: VecDeque::new(),
            queued_bytes: 0,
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
        let answer = self
            .send_request("hello", params)
            .and_then(|id| self.wait(id, deadline));
        let outcome = match answer {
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
        let limit = request_deadline(self.request_timeout, method, &params);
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
        self.send(frame).map_err(CallError::Broken)?;
        match self.wait(id, Instant::now() + limit) {
            Ok(Outcome::Ok { result }) => Ok(result),
            Ok(Outcome::Err { error }) => Err(CallError::Remote(error.normalized())),
            Err(Wait::Broken(error)) => Err(CallError::Broken(error)),
            Err(Wait::Deadline) => self.cancel(method, id, limit),
        }
    }

    /// The deadline passed: ask the provider to stop, and kill it if it does
    /// not answer.
    fn cancel(&mut self, method: &str, id: u64, waited: Duration) -> Result<Value, CallError> {
        self.send(line(&json!({
            "version": VERSION_V1, "method": "$/cancel", "params": {"id": id},
        })))
        .map_err(CallError::Broken)?;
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
        let (notification, bytes) = self.notifications.pop_front()?;
        self.queued_bytes -= bytes;
        Some(notification)
    }

    /// The next notification, waiting up to `timeout` for one. What the
    /// provider had already sent by then is still read, so that a zero timeout
    /// finds it, but no more than that.
    pub fn next_notification(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Notification>, ProviderError> {
        let deadline = Instant::now() + timeout;
        let mut late = 0;
        loop {
            if let Some(notification) = self.queued_notification() {
                return Ok(Some(notification));
            }
            if self.dead || self.shut_down {
                return Err(self.gone());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                if late == RECEIVE_QUEUE {
                    return Ok(None);
                }
                late += 1;
            }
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
        let deadline = Instant::now() + self.shutdown_grace;
        let answer = self
            .send_request("$/shutdown", json!({}))
            .and_then(|id| self.wait(id, deadline));
        self.input = None;
        let exit_by = Instant::now() + self.shutdown_grace;
        while !self.child.has_exited() && Instant::now() < exit_by {
            std::thread::sleep(Duration::from_millis(10));
        }
        // Nothing, once it has exited by itself: a process it left running may
        // be a target it launched and released.
        self.child.kill();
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
    fn send_request(&mut self, method: &str, params: Value) -> Result<u64, Wait> {
        let id = self.next_id;
        let frame = self.request_frame(method, params);
        self.next_id += 1;
        self.send(frame).map_err(Wait::Broken)?;
        Ok(id)
    }

    /// Hand a frame to the writer thread. An input that is closed shows as the
    /// end of the provider's output; one that is not being read ends the
    /// session here.
    fn send(&mut self, frame: Vec<u8>) -> Result<(), ProviderError> {
        let sent = self.input.as_ref().map(|input| input.try_send(frame));
        match sent {
            Some(Err(TrySendError::Full(_))) => {
                Err(self.kill(codes::RESOURCE_EXHAUSTED, "does not read its input"))
            }
            _ => Ok(()),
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
                // Echoed below: a number keeps the refusal small.
                let Some(id) = id.as_u64() else {
                    return Err(violation(self));
                };
                self.send(line(&json!({
                    "version": VERSION_V1,
                    "id": id,
                    "error": {"code": codes::UNSUPPORTED, "message": "Fission offers no namespace"},
                })))
                .map_err(Wait::Broken)?;
                return Ok(None);
            }
            return match serde_json::from_value(value) {
                Ok(notification) => {
                    self.queue(notification, frame.len())
                        .map_err(Wait::Broken)?;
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

    /// Keep a notification for the caller, within the rate and the bounds. A
    /// stop changes what the host believes about the target, so it is never
    /// dropped: it takes the place of others, and a provider that fills the
    /// queue with stops is stopped itself.
    fn queue(&mut self, notification: Notification, bytes: usize) -> Result<(), ProviderError> {
        let is_stop = |notification: &Notification| notification.method == "debug.stopped";
        if self.window.0.elapsed() >= Duration::from_secs(1) {
            self.window = (Instant::now(), 0);
        }
        self.window.1 = self.window.1.saturating_add(1);
        let stop = is_stop(&notification);
        if !stop && (self.window.1 > NOTIFICATIONS_PER_SECOND || self.queue_is_full(bytes)) {
            self.provenance.notifications_dropped += 1;
            return Ok(());
        }
        while self.queue_is_full(bytes) {
            let other = self.notifications.iter().position(|(n, _)| !is_stop(n));
            let Some((_, freed)) = other.and_then(|at| self.notifications.remove(at)) else {
                return Err(self.kill(
                    codes::RESOURCE_EXHAUSTED,
                    "sent more unread stops than Fission keeps",
                ));
            };
            self.queued_bytes -= freed;
            self.provenance.notifications_dropped += 1;
        }
        self.queued_bytes += bytes;
        self.notifications.push_back((notification, bytes));
        Ok(())
    }

    /// Whether `bytes` more would pass a bound.
    fn queue_is_full(&self, bytes: usize) -> bool {
        self.notifications.len() >= MAX_QUEUED_NOTIFICATIONS
            || (!self.notifications.is_empty() && self.queued_bytes + bytes > MAX_QUEUED_BYTES)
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

    /// Stop the process and what it started, and describe why, with the end of
    /// its stderr.
    fn kill(&mut self, code: &str, message: impl Into<String>) -> ProviderError {
        self.dead = true;
        self.input = None;
        self.child.kill();
        // The pipe closes with the process, unless something out of reach
        // holds it; do not wait long for that.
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
}

impl Drop for Session {
    fn drop(&mut self) {
        self.input = None;
        self.child.kill();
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A session whose provider had already sent `frames`: the threads are left
    /// out, so what is read of them does not depend on timing.
    fn session_with(frames: &[Vec<u8>]) -> (Session, Receiver<Vec<u8>>) {
        let mut command = Command::new(std::env::current_exe().expect("this test"));
        command
            .arg("--list")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let (sender, output) = mpsc::sync_channel(frames.len());
        for frame in frames {
            sender
                .send(Incoming::Frame(frame.clone()))
                .expect("room for every frame");
        }
        let (input, sent) = mpsc::sync_channel(SEND_QUEUE);
        let session = Session {
            provider: "test".to_string(),
            child: ProcessTree::spawn(&mut command).expect("spawn"),
            input: Some(input),
            output,
            stderr: Arc::default(),
            stderr_done: Arc::new(AtomicBool::new(true)),
            next_id: 0,
            request_timeout: Some(Duration::ZERO),
            cancel_grace: Duration::ZERO,
            shutdown_grace: Duration::ZERO,
            max_send: DEFAULT_MAX_FRAME_BYTES as usize,
            namespaces: Vec::new(),
            notifications: VecDeque::new(),
            queued_bytes: 0,
            window: (Instant::now(), 0),
            dead: false,
            first_failure: None,
            shut_down: false,
            provenance: Provenance {
                provider: "test".to_string(),
                version: String::new(),
                sha256: String::new(),
                pinned: false,
                confinement: Confinement::without_launcher(),
                notifications_dropped: 0,
            },
            _scratch: tempdir().expect("scratch"),
        };
        (session, sent)
    }

    #[test]
    fn a_debug_request_outlasts_the_waits_of_its_provider() {
        let seconds = |configured: Option<u64>, method| {
            let configured = configured.map(Duration::from_secs);
            request_deadline(configured, method, &json!({})).as_secs()
        };
        assert_eq!(seconds(None, "debug.attach"), 40);
        assert_eq!(seconds(None, "prove.solve"), 10);
        assert_eq!(seconds(Some(15), "debug.step"), 15);
        assert_eq!(seconds(Some(3600), "debug.step"), 600);
    }

    #[test]
    fn only_an_event_poll_adds_its_wait_to_the_deadline() {
        let seconds = |method, wait: u64| {
            request_deadline(None, method, &json!({"timeout_ms": wait})).as_secs()
        };
        assert_eq!(seconds("debug.events.poll", 5000), 45);
        assert_eq!(seconds("debug.step", 5000), 40);
        assert_eq!(seconds("debug.events.poll", u64::MAX), 600);
    }

    #[test]
    fn a_wait_for_a_notification_ends_while_the_provider_goes_on() {
        let ask = br#"{"version":1,"id":7,"method":"analysis.info","params":{}}"#;
        let (mut session, _sent) = session_with(&vec![ask.to_vec(); 3 * RECEIVE_QUEUE]);
        let notification = session.next_notification(Duration::ZERO).expect("alive");
        assert!(notification.is_none());
        let unread = session.output.try_iter().count();
        assert_eq!(unread, 2 * RECEIVE_QUEUE, "it read on past its deadline");
    }

    #[test]
    fn a_zero_wait_finds_a_stop_behind_other_messages() {
        let ask = br#"{"version":1,"id":7,"method":"analysis.info","params":{}}"#;
        let stop = br#"{"version":1,"method":"debug.stopped","params":{"reason":"step"}}"#;
        let (mut session, _sent) = session_with(&[ask.to_vec(), ask.to_vec(), stop.to_vec()]);
        let notification = session.next_notification(Duration::ZERO).expect("alive");
        assert_eq!(notification.expect("the stop").method, "debug.stopped");
    }
}

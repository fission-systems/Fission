//! Concurrent call queue, admission control, cancellation, logging, progress, and worker loop.

use crate::model::{LogLevel, PromptError, ResourceError, ServerCapabilities};
use crate::process::{ChildOutcome, output_until_with_limit};
use crate::protocol::{
    Action, Protocol, ToolCall, failure, notification, paginate, success, tool_error,
    tool_result_with_limits,
};
use crate::{ArgvError, ChildCommand, ServerInfo, ServerLimits, ToolRunner};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Write};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const LOG_LEVEL_UNSET: u8 = u8::MAX;

/// A tools-only/resource/prompt MCP server whose tool calls run as child processes.
pub struct Server<R> {
    pub info: ServerInfo,
    pub runner: R,
    pub child: ChildCommand,
}

/// An admitted call waiting for a worker.
struct Job {
    call: ToolCall,
    key: String,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    /// Input ended or output broke: workers finish (or drain on broken output), then stop.
    closed: bool,
}

/// What the reading thread, the workers and the queue timer share.
struct Session<W> {
    out: Mutex<W>,
    /// Set once writing to `out` fails (e.g. client closed the pipe), so
    /// remaining queued jobs are dropped instead of spawning doomed children.
    output_closed: AtomicBool,
    /// Minimum log level enabled by `logging/setLevel`; `LOG_LEVEL_UNSET` until set.
    min_log_level: AtomicU8,
    queue: Mutex<Queue>,
    /// Wakes workers and the timer when the queue changes.
    changed: Condvar,
    /// Cancellation flag of every admitted call, queued or running, by id.
    admitted: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl<W: Write> Session<W> {
    fn reply(&self, message: &Value) -> bool {
        if self.output_closed.load(Ordering::Acquire) {
            return false;
        }
        if let Err(error) = write_message(&self.out, message) {
            self.output_closed.store(true, Ordering::Release);
            eprintln!("fission mcp: cannot write a reply: {error:#}");
            self.abort_all_on_disconnect();
            return false;
        }
        true
    }

    fn set_log_level(&self, level: LogLevel) {
        self.min_log_level.store(level as u8, Ordering::Release);
    }

    fn log(&self, level: LogLevel, logger: &str, data: Value) {
        let min = self.min_log_level.load(Ordering::Acquire);
        if min == LOG_LEVEL_UNSET || (level as u8) < min {
            return;
        }
        self.reply(&notification(
            "notifications/message",
            json!({
                "level": level.as_str(),
                "logger": logger,
                "data": data,
            }),
        ));
    }

    fn progress(&self, token: Option<&Value>, progress: u64, total: u64, message: &str) {
        let Some(token) = token else {
            return;
        };
        self.reply(&notification(
            "notifications/progress",
            json!({
                "progressToken": token,
                "progress": progress,
                "total": total,
                "message": message,
            }),
        ));
    }

    fn abort_all_on_disconnect(&self) {
        for flag in lock_unpoisoned(&self.admitted).values() {
            flag.store(true, Ordering::Release);
        }
        let mut queue = lock_unpoisoned(&self.queue);
        queue.closed = true;
        let dropped = std::mem::take(&mut queue.jobs);
        drop(queue);
        for job in dropped {
            self.finish(&job.key);
        }
        self.changed.notify_all();
    }

    fn finish(&self, key: &str) {
        lock_unpoisoned(&self.admitted).remove(key);
    }
}

/// Guarantees an admitted request ID is removed even if the worker panics.
pub(crate) struct AdmittedGuard<'a, W: Write> {
    session: &'a Session<W>,
    key: String,
}

impl<W: Write> Drop for AdmittedGuard<'_, W> {
    fn drop(&mut self) {
        self.session.finish(&self.key);
    }
}

#[cfg(test)]
pub(crate) fn verify_admitted_guard_cleans_up_on_panic() {
    let session = Session {
        out: Mutex::new(Vec::<u8>::new()),
        output_closed: AtomicBool::new(false),
        min_log_level: AtomicU8::new(LOG_LEVEL_UNSET),
        queue: Mutex::new(Queue::default()),
        changed: Condvar::new(),
        admitted: Mutex::new(HashMap::from([(
            "1".to_string(),
            Arc::new(AtomicBool::new(false)),
        )])),
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = AdmittedGuard {
            session: &session,
            key: "1".to_string(),
        };
        panic!("simulated worker panic");
    }));
    assert!(result.is_err());
    assert!(lock_unpoisoned(&session.admitted).is_empty());
}

impl<R: ToolRunner> Server<R> {
    /// Capabilities advertised by this server based on `ToolRunner` hooks.
    pub fn capabilities(&self) -> ServerCapabilities {
        ServerCapabilities {
            tools: true,
            resources: !self.runner.resources().is_empty(),
            prompts: !self.runner.prompts().is_empty(),
            logging: true,
        }
    }

    /// The child process for one call: its arguments, and an environment
    /// without the variables the runner removes.
    fn child_command(&self, argv: &[String]) -> Command {
        let child = &self.child;
        let mut command = Command::new(&child.program);
        command.args(&child.leading_args).args(argv);
        for name in self.runner.removed_env_vars() {
            command.env_remove(name);
        }
        command
    }

    /// Answer one `tools/call`.
    pub fn call(&self, call: ToolCall) -> Value {
        self.call_until(
            call,
            &ServerLimits::default(),
            None::<&Session<std::io::Sink>>,
            &|| false,
        )
    }

    /// Answer one `tools/call`, stopping its child once `cancelled` holds.
    fn call_until<W: Write>(
        &self,
        call: ToolCall,
        limits: &ServerLimits,
        session: Option<&Session<W>>,
        cancelled: &impl Fn() -> bool,
    ) -> Value {
        let ToolCall {
            id,
            tool,
            arguments,
            progress_token,
        } = call;
        let timeout = self
            .runner
            .call_timeout(&tool, &arguments)
            .unwrap_or(self.child.timeout);
        let argv = match self.runner.argv(&tool, &arguments) {
            Ok(argv) => argv,
            Err(ArgvError::UnknownTool(tool)) => {
                return failure(id, -32602, format!("unknown tool: {tool}"));
            }
            Err(ArgvError::InvalidArguments(message)) => return success(id, tool_error(message)),
        };
        if let Some(session) = session {
            session.progress(progress_token.as_ref(), 0, 2, &format!("starting {tool}"));
            session.log(
                LogLevel::Info,
                "fission.mcp.worker",
                json!({ "event": "start", "tool": tool }),
            );
        }
        let child = &self.child;
        let mut command = self.child_command(&argv);
        let result = match output_until_with_limit(
            &mut command,
            timeout,
            limits.max_child_output_bytes,
            cancelled,
        ) {
            Ok(ChildOutcome::Exited(output)) => tool_result_with_limits(
                &child.display_name,
                self.runner.dropped_item_fields(&tool),
                Some(output.status),
                &String::from_utf8_lossy(&output.stdout),
                &String::from_utf8_lossy(&output.stderr),
                limits.diagnostic_tail_chars,
            ),
            Ok(ChildOutcome::Cancelled) => {
                if let Some(session) = session {
                    session.log(
                        LogLevel::Notice,
                        "fission.mcp.worker",
                        json!({ "event": "cancelled", "tool": tool }),
                    );
                }
                tool_error("tool call cancelled")
            }
            Ok(ChildOutcome::TimedOut) => {
                if let Some(session) = session {
                    session.log(
                        LogLevel::Warning,
                        "fission.mcp.worker",
                        json!({
                            "event": "timeout",
                            "tool": tool,
                            "timeout_secs": timeout.as_secs(),
                        }),
                    );
                }
                tool_error(format!(
                    "{} timed out after {} seconds",
                    child.display_name,
                    timeout.as_secs()
                ))
            }
            Ok(ChildOutcome::OutputLimitExceeded { stream, limit }) => {
                if let Some(session) = session {
                    session.log(
                        LogLevel::Warning,
                        "fission.mcp.worker",
                        json!({
                            "event": "output_limit_exceeded",
                            "tool": tool,
                            "stream": stream,
                            "limit_bytes": limit,
                        }),
                    );
                }
                tool_error(format!(
                    "{} {stream} exceeded the {limit} byte limit",
                    child.display_name
                ))
            }
            Err(error) => {
                if let Some(session) = session {
                    session.log(
                        LogLevel::Error,
                        "fission.mcp.worker",
                        json!({
                            "event": "spawn_error",
                            "tool": tool,
                            "error": error.to_string(),
                        }),
                    );
                }
                tool_error(format!("cannot run {}: {error}", child.program.display()))
            }
        };
        if let Some(session) = session
            && !cancelled()
        {
            session.progress(progress_token.as_ref(), 2, 2, &format!("finished {tool}"));
        }
        success(id, result)
    }

    /// Serve requests from `input` until it ends, writing every reply to
    /// `output`, and return once every queued call has been answered.
    pub fn serve(&self, input: impl BufRead, output: impl Write + Send) -> Result<()> {
        self.serve_with_limits(ServerLimits::default(), input, output)
    }

    /// Serve requests with explicit concurrency, queue, and message/output limits.
    pub fn serve_with_limits(
        &self,
        limits: ServerLimits,
        mut input: impl BufRead,
        output: impl Write + Send,
    ) -> Result<()> {
        let limits = limits.normalized();
        let capabilities = self.capabilities();
        let protocol = Protocol {
            info: self.info.clone(),
            tools: self.runner.tools(),
        };
        let session = Session {
            out: Mutex::new(output),
            output_closed: AtomicBool::new(false),
            min_log_level: AtomicU8::new(LOG_LEVEL_UNSET),
            queue: Mutex::new(Queue::default()),
            changed: Condvar::new(),
            admitted: Mutex::new(HashMap::new()),
        };
        let session = &session;
        thread::scope(|scope| {
            // Only workers start children. Calls queue so input can still
            // serve ping, cancellations and other immediate replies while
            // every worker is busy.
            for _ in 0..limits.workers {
                thread::Builder::new().spawn_scoped(scope, move || self.work(session, &limits))?;
            }
            thread::Builder::new()
                .spawn_scoped(scope, move || expire_queued(session, limits.queue_wait))?;
            let read = self.read_requests(&protocol, capabilities, &limits, &mut input, session);
            // Close the queue even if reading failed, so the scope can end:
            // workers answer what is queued, then stop.
            lock_unpoisoned(&session.queue).closed = true;
            session.changed.notify_all();
            read
        })
    }

    fn read_requests<W: Write>(
        &self,
        protocol: &Protocol,
        capabilities: ServerCapabilities,
        limits: &ServerLimits,
        input: &mut impl BufRead,
        session: &Session<W>,
    ) -> Result<()> {
        let mut line = Vec::new();
        while let Some(action) = protocol
            .read_message_with(
                input,
                &mut line,
                limits.max_message_bytes,
                capabilities,
                limits.page_size,
            )
            .context("reading an MCP message from stdin")?
        {
            if session.output_closed.load(Ordering::Acquire) {
                break;
            }
            match action {
                Action::Reply(reply) => {
                    if !session.reply(&reply) {
                        break;
                    }
                }
                Action::Silent => {}
                Action::Cancel(request) => cancel(session, &request.to_string()),
                Action::SetLogLevel { id, level } => {
                    session.set_log_level(level);
                    if !session.reply(&success(id, json!({}))) {
                        break;
                    }
                }
                Action::ListResources { id, cursor } => {
                    let resources: Vec<Value> = self
                        .runner
                        .resources()
                        .iter()
                        .map(|r| r.to_json())
                        .collect();
                    let reply = match paginate(&resources, cursor.as_deref(), limits.page_size) {
                        Ok((page, Some(next))) => {
                            success(id, json!({ "resources": page, "nextCursor": next }))
                        }
                        Ok((page, None)) => success(id, json!({ "resources": page })),
                        Err(msg) => failure(id, -32602, msg),
                    };
                    if !session.reply(&reply) {
                        break;
                    }
                }
                Action::ReadResource { id, uri } => {
                    let reply = match self.runner.read_resource(&uri) {
                        Ok(contents) => {
                            let items: Vec<Value> = contents.iter().map(|c| c.to_json()).collect();
                            success(id, json!({ "contents": items }))
                        }
                        Err(ResourceError::NotFound(missing)) => {
                            failure(id, -32002, format!("resource not found: {missing}"))
                        }
                        Err(ResourceError::Internal(msg)) => failure(id, -32603, msg),
                    };
                    if !session.reply(&reply) {
                        break;
                    }
                }
                Action::ListPrompts { id, cursor } => {
                    let prompts: Vec<Value> =
                        self.runner.prompts().iter().map(|p| p.to_json()).collect();
                    let reply = match paginate(&prompts, cursor.as_deref(), limits.page_size) {
                        Ok((page, Some(next))) => {
                            success(id, json!({ "prompts": page, "nextCursor": next }))
                        }
                        Ok((page, None)) => success(id, json!({ "prompts": page })),
                        Err(msg) => failure(id, -32602, msg),
                    };
                    if !session.reply(&reply) {
                        break;
                    }
                }
                Action::GetPrompt {
                    id,
                    name,
                    arguments,
                } => {
                    let reply = match self.runner.get_prompt(&name, &arguments) {
                        Ok(result) => success(id, result.to_json()),
                        Err(PromptError::UnknownPrompt(unknown)) => {
                            failure(id, -32602, format!("unknown prompt: {unknown}"))
                        }
                        Err(PromptError::InvalidArguments(msg)) => failure(id, -32602, msg),
                    };
                    if !session.reply(&reply) {
                        break;
                    }
                }
                Action::Call(call) => {
                    let key = call.id.to_string();
                    let cancelled = Arc::new(AtomicBool::new(false));
                    {
                        let mut admitted = lock_unpoisoned(&session.admitted);
                        if admitted.contains_key(&key) {
                            drop(admitted);
                            if !session.reply(&failure(
                                call.id,
                                -32600,
                                "request id is already in use",
                            )) {
                                break;
                            }
                            continue;
                        }
                        if admitted.len() >= limits.max_admitted {
                            drop(admitted);
                            session.log(
                                LogLevel::Warning,
                                "fission.mcp.queue",
                                json!({
                                    "event": "server_busy",
                                    "tool": call.tool,
                                    "max_admitted": limits.max_admitted,
                                }),
                            );
                            if !session.reply(&success(call.id, tool_error("MCP server is busy"))) {
                                break;
                            }
                            continue;
                        }
                        admitted.insert(key.clone(), Arc::clone(&cancelled));
                    }
                    let deadline = Instant::now() + limits.queue_wait;
                    lock_unpoisoned(&session.queue).jobs.push_back(Job {
                        call,
                        key,
                        cancelled,
                        deadline,
                    });
                    session.changed.notify_all();
                }
            }
        }
        Ok(())
    }

    /// One worker: run queued calls until the queue is closed and empty. A
    /// cancelled call gets no reply.
    fn work<W: Write>(&self, session: &Session<W>, limits: &ServerLimits) {
        loop {
            let job = {
                let mut queue = lock_unpoisoned(&session.queue);
                loop {
                    if let Some(job) = queue.jobs.pop_front() {
                        break Some(job);
                    }
                    if queue.closed {
                        break None;
                    }
                    queue = session
                        .changed
                        .wait(queue)
                        .unwrap_or_else(|e| e.into_inner());
                }
            };
            let Some(job) = job else { return };
            let _guard = AdmittedGuard {
                session,
                key: job.key,
            };
            // Wake the timer: the front of the queue changed.
            session.changed.notify_all();
            let is_cancelled = || {
                job.cancelled.load(Ordering::Acquire)
                    || session.output_closed.load(Ordering::Acquire)
            };
            if !is_cancelled() {
                let reply = self.call_until(job.call, limits, Some(session), &is_cancelled);
                if !is_cancelled() {
                    session.reply(&reply);
                }
            }
        }
    }
}

/// Mark an admitted call cancelled: a queued one leaves the queue, a running
/// one's child is stopped by its worker. Neither gets a reply.
fn cancel<W: Write>(session: &Session<W>, key: &str) {
    let Some(flag) = lock_unpoisoned(&session.admitted).get(key).cloned() else {
        return;
    };
    flag.store(true, Ordering::Release);
    let mut queue = lock_unpoisoned(&session.queue);
    let before = queue.jobs.len();
    queue.jobs.retain(|job| job.key != key);
    let removed = queue.jobs.len() != before;
    drop(queue);
    if removed {
        session.finish(key);
        session.changed.notify_all();
    }
}

/// The queue timer: answer each call that waited `queue_wait` for a worker.
/// Every call waits the same time, so the front of the queue expires first.
fn expire_queued<W: Write>(session: &Session<W>, queue_wait: Duration) {
    loop {
        let mut expired = Vec::new();
        {
            let mut queue = lock_unpoisoned(&session.queue);
            loop {
                let now = Instant::now();
                while queue.jobs.front().is_some_and(|job| job.deadline <= now) {
                    expired.extend(queue.jobs.pop_front());
                }
                if !expired.is_empty() {
                    break;
                }
                if queue.closed && queue.jobs.is_empty() {
                    return;
                }
                queue = match queue.jobs.front() {
                    Some(job) => {
                        let wait = job.deadline.saturating_duration_since(now);
                        session
                            .changed
                            .wait_timeout(queue, wait)
                            .unwrap_or_else(|e| e.into_inner())
                            .0
                    }
                    None => session
                        .changed
                        .wait(queue)
                        .unwrap_or_else(|e| e.into_inner()),
                };
            }
        }
        for job in expired {
            let _guard = AdmittedGuard {
                session,
                key: job.key,
            };
            if !job.cancelled.load(Ordering::Acquire)
                && !session.output_closed.load(Ordering::Acquire)
            {
                session.log(
                    LogLevel::Warning,
                    "fission.mcp.queue",
                    json!({
                        "event": "queue_timeout",
                        "tool": job.call.tool,
                        "queue_wait_ms": queue_wait.as_millis(),
                    }),
                );
                session.reply(&success(
                    job.call.id,
                    tool_error(format!(
                        "MCP tool queue wait exceeded {} ms",
                        queue_wait.as_millis()
                    )),
                ));
            }
        }
    }
}

fn write_message(out: &Mutex<impl Write>, message: &Value) -> Result<()> {
    let mut line = serde_json::to_string(message)?;
    line.push('\n');
    let mut out = lock_unpoisoned(out);
    out.write_all(line.as_bytes())?;
    out.flush()?;
    Ok(())
}

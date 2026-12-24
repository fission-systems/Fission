//! Concurrent call queue, admission control, cancellation, logging, progress, tasks, and worker loop.

use crate::model::{
    LogLevel, PromptError, ResourceError, ServerCapabilities, TaskInfo, TaskStatus,
};
use crate::process::{ChildOutcome, output_until_with_limit};
use crate::protocol::{
    Action, Protocol, ToolCall, failure, notification, paginate, success, tool_error,
    tool_result_from_envelope, tool_result_with_limits,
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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LOG_LEVEL_UNSET: u8 = u8::MAX;
const MAX_TRACKED_TASKS: usize = 256;
const TASK_POLL_INTERVAL_MS: u64 = 100;
const MAX_RETAINED_WRITE_BUF_BYTES: usize = 256 * 1024;

struct OutputSink<W> {
    writer: W,
    buf: Vec<u8>,
}

impl<W> OutputSink<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            buf: Vec::with_capacity(4096),
        }
    }
}

struct CachedLists {
    resources: Vec<Value>,
    templates: Vec<Value>,
    prompts: Vec<Value>,
}

/// A tools/resource/prompt/task MCP server whose tool calls run as child processes.
pub struct Server<R> {
    pub info: ServerInfo,
    pub runner: R,
    pub child: ChildCommand,
}

/// An admitted call waiting for a worker.
struct Job {
    call: ToolCall,
    key: String,
    task_id: Option<String>,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    /// Input ended or output broke: workers finish (or drain on broken output), then stop.
    closed: bool,
}

enum TaskOutcome {
    Pending,
    Result(Value),
    RpcError { code: i64, message: String },
}

struct TaskRecord {
    info: TaskInfo,
    request_key: String,
    outcome: TaskOutcome,
    waiters: Vec<Value>,
}

#[derive(Default)]
struct TaskStore {
    next_seq: u64,
    order: VecDeque<String>,
    tasks: HashMap<String, TaskRecord>,
}

impl TaskStore {
    fn create(&mut self, request_key: String, ttl: Option<u64>) -> TaskInfo {
        self.next_seq += 1;
        let task_id = format!("task-{}", self.next_seq);
        let now = utc_now_rfc3339();
        let info = TaskInfo {
            task_id: task_id.clone(),
            status: TaskStatus::Working,
            status_message: None,
            created_at: now.clone(),
            last_updated_at: now,
            ttl,
            poll_interval: Some(TASK_POLL_INTERVAL_MS),
        };
        if self.order.len() >= MAX_TRACKED_TASKS {
            // Prefer evicting the oldest terminal task so active work stays tracked.
            let evict_pos = self
                .order
                .iter()
                .position(|id| {
                    self.tasks
                        .get(id)
                        .is_some_and(|t| t.info.status.is_terminal())
                })
                .unwrap_or(0);
            if let Some(evicted) = self.order.remove(evict_pos) {
                self.tasks.remove(&evicted);
            }
        }
        self.order.push_back(task_id.clone());
        self.tasks.insert(
            task_id,
            TaskRecord {
                info: info.clone(),
                request_key,
                outcome: TaskOutcome::Pending,
                waiters: Vec::new(),
            },
        );
        info
    }

    fn list_info(&self) -> Vec<Value> {
        self.order
            .iter()
            .filter_map(|id| self.tasks.get(id))
            .map(|record| record.info.to_json())
            .collect()
    }

    fn get_info(&self, task_id: &str) -> Option<TaskInfo> {
        self.tasks.get(task_id).map(|record| record.info.clone())
    }

    fn resolve_or_wait(&mut self, task_id: &str, waiter_id: Value) -> Option<Result<Value, ()>> {
        let record = self.tasks.get_mut(task_id)?;
        match &record.outcome {
            TaskOutcome::Pending => {
                record.waiters.push(waiter_id);
                Some(Err(()))
            }
            TaskOutcome::Result(result) => {
                Some(Ok(success(waiter_id, with_related_task(result, task_id))))
            }
            TaskOutcome::RpcError { code, message } => {
                Some(Ok(failure(waiter_id, *code, message.clone())))
            }
        }
    }

    fn finish(
        &mut self,
        task_id: &str,
        status: TaskStatus,
        status_message: Option<String>,
        outcome: TaskOutcome,
    ) -> Option<(TaskInfo, Vec<Value>)> {
        let record = self.tasks.get_mut(task_id)?;
        if record.info.status.is_terminal() {
            return None;
        }
        record.info.status = status;
        record.info.status_message = status_message;
        record.info.last_updated_at = utc_now_rfc3339();
        record.outcome = outcome;
        let waiters = std::mem::take(&mut record.waiters);
        let reply_template = match &record.outcome {
            TaskOutcome::Result(result) => Ok(with_related_task(result, task_id)),
            TaskOutcome::RpcError { code, message } => Err((*code, message.clone())),
            TaskOutcome::Pending => unreachable!("finish sets terminal outcome"),
        };
        let replies = waiters
            .into_iter()
            .map(|id| match &reply_template {
                Ok(res) => success(id, res.clone()),
                Err((code, msg)) => failure(id, *code, msg.clone()),
            })
            .collect();
        Some((record.info.clone(), replies))
    }

    fn mark_cancelled(&mut self, task_id: &str) -> Option<(String, TaskInfo, Vec<Value>)> {
        let record = self.tasks.get_mut(task_id)?;
        let key = record.request_key.clone();
        if record.info.status.is_terminal() {
            return Some((key, record.info.clone(), Vec::new()));
        }
        record.info.status = TaskStatus::Cancelled;
        record.info.status_message = Some("cancelled".to_string());
        record.info.last_updated_at = utc_now_rfc3339();
        let result = tool_error("tool call cancelled");
        let related = with_related_task(&result, task_id);
        record.outcome = TaskOutcome::Result(result);
        let waiters = std::mem::take(&mut record.waiters);
        let replies = waiters
            .into_iter()
            .map(|id| success(id, related.clone()))
            .collect();
        Some((key, record.info.clone(), replies))
    }
}

fn with_related_task(result: &Value, task_id: &str) -> Value {
    let mut out = result.clone();
    if let Some(obj) = out.as_object_mut() {
        let meta = obj
            .entry("_meta".to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(meta_obj) = meta.as_object_mut() {
            meta_obj.insert(
                "io.modelcontextprotocol/related-task".to_string(),
                json!({ "taskId": task_id }),
            );
        }
    }
    out
}

/// Format `SystemTime::now()` as RFC-3339 UTC without external date crates.
fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    // Howard Hinnant's civil-from-days conversion (epoch 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// What the reading thread, the workers and the queue timer share.
struct Session<W> {
    out: Mutex<OutputSink<W>>,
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
    /// Bounded history of task-augmented `tools/call` executions (`tasks/*`).
    tasks: Mutex<TaskStore>,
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

    fn complete_task(
        &self,
        task_id: Option<&str>,
        status: TaskStatus,
        status_message: Option<String>,
        outcome: TaskOutcome,
    ) {
        let Some(task_id) = task_id else {
            return;
        };
        let finished =
            lock_unpoisoned(&self.tasks).finish(task_id, status, status_message, outcome);
        if let Some((info, replies)) = finished {
            for reply in replies {
                self.reply(&reply);
            }
            self.reply(&notification("notifications/tasks/status", info.to_json()));
        }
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
        out: Mutex::new(OutputSink::new(Vec::<u8>::new())),
        output_closed: AtomicBool::new(false),
        min_log_level: AtomicU8::new(LOG_LEVEL_UNSET),
        queue: Mutex::new(Queue::default()),
        changed: Condvar::new(),
        admitted: Mutex::new(HashMap::from([(
            "1".to_string(),
            Arc::new(AtomicBool::new(false)),
        )])),
        tasks: Mutex::new(TaskStore::default()),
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
        let resources =
            !self.runner.resources().is_empty() || !self.runner.resource_templates().is_empty();
        let prompts = !self.runner.prompts().is_empty();
        ServerCapabilities {
            tools: true,
            resources,
            prompts,
            completions: resources || prompts,
            logging: true,
            tasks: true,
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

    /// Execute a `tools/call` and return either a JSON-RPC `result` payload or `(code, message)` RPC error.
    fn execute_call<W: Write>(
        &self,
        tool: &str,
        arguments: &serde_json::Map<String, Value>,
        progress_token: Option<&Value>,
        limits: &ServerLimits,
        session: Option<&Session<W>>,
        cancelled: &impl Fn() -> bool,
    ) -> std::result::Result<Value, (i64, String)> {
        let timeout = self
            .runner
            .call_timeout(tool, arguments)
            .unwrap_or(self.child.timeout);
        let argv = match self.runner.argv(tool, arguments) {
            Ok(argv) => argv,
            Err(ArgvError::UnknownTool(tool)) => {
                return Err((-32602, format!("unknown tool: {tool}")));
            }
            Err(ArgvError::InvalidArguments(message)) => return Ok(tool_error(message)),
        };
        if let Some(session) = session {
            session.progress(progress_token, 0, 2, &format!("starting {tool}"));
            session.log(
                LogLevel::Info,
                "fission.mcp.worker",
                json!({ "event": "start", "tool": tool }),
            );
        }
        let child = &self.child;
        let mut command = self.child_command(&argv);
        let child_state = self.runner.prepare_child(tool, &mut command);
        let started = Instant::now();
        let result = match output_until_with_limit(
            &mut command,
            timeout,
            limits.max_child_output_bytes,
            cancelled,
        ) {
            Ok(ChildOutcome::Exited(output)) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let dropped = self.runner.dropped_item_fields(tool, arguments);
                if let Some(envelope) = self.runner.wrap_child_output(
                    &argv,
                    child_state.as_deref(),
                    Some(output.status),
                    &stdout,
                    &stderr,
                    started.elapsed(),
                ) {
                    tool_result_from_envelope(envelope, dropped)
                } else {
                    tool_result_with_limits(
                        &child.display_name,
                        dropped,
                        Some(output.status),
                        &stdout,
                        &stderr,
                        limits.diagnostic_tail_chars,
                    )
                }
            }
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
            session.progress(progress_token, 2, 2, &format!("finished {tool}"));
        }
        Ok(result)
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
            ..
        } = call;
        match self.execute_call(
            &tool,
            &arguments,
            progress_token.as_ref(),
            limits,
            session,
            cancelled,
        ) {
            Ok(result) => success(id, result),
            Err((code, msg)) => failure(id, code, msg),
        }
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
        let resource_list = self.runner.resources();
        let template_list = self.runner.resource_templates();
        let prompt_list = self.runner.prompts();
        let has_resources = !resource_list.is_empty() || !template_list.is_empty();
        let has_prompts = !prompt_list.is_empty();
        let capabilities = ServerCapabilities {
            tools: true,
            resources: has_resources,
            prompts: has_prompts,
            completions: has_resources || has_prompts,
            logging: true,
            tasks: true,
        };
        let cached = CachedLists {
            resources: resource_list.iter().map(|r| r.to_json()).collect(),
            templates: template_list.iter().map(|t| t.to_json()).collect(),
            prompts: prompt_list.iter().map(|p| p.to_json()).collect(),
        };
        let protocol = Protocol {
            info: self.info.clone(),
            tools: self.runner.tools(),
        };
        let session = Session {
            out: Mutex::new(OutputSink::new(output)),
            output_closed: AtomicBool::new(false),
            min_log_level: AtomicU8::new(LOG_LEVEL_UNSET),
            queue: Mutex::new(Queue::default()),
            changed: Condvar::new(),
            admitted: Mutex::new(HashMap::new()),
            tasks: Mutex::new(TaskStore::default()),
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
            let read = self.read_requests(
                &protocol,
                capabilities,
                &cached,
                &limits,
                &mut input,
                session,
            );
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
        cached: &CachedLists,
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
                    let reply =
                        match paginate(&cached.resources, cursor.as_deref(), limits.page_size) {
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
                Action::ListResourceTemplates { id, cursor } => {
                    let reply =
                        match paginate(&cached.templates, cursor.as_deref(), limits.page_size) {
                            Ok((page, Some(next))) => success(
                                id,
                                json!({ "resourceTemplates": page, "nextCursor": next }),
                            ),
                            Ok((page, None)) => success(id, json!({ "resourceTemplates": page })),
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
                    let reply = match paginate(&cached.prompts, cursor.as_deref(), limits.page_size)
                    {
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
                Action::Complete {
                    id,
                    reference,
                    argument,
                    context,
                } => {
                    let result = self.runner.complete(&reference, &argument, &context);
                    if !session.reply(&success(id, result.to_json())) {
                        break;
                    }
                }
                Action::ListTasks { id, cursor } => {
                    let tasks = lock_unpoisoned(&session.tasks).list_info();
                    let reply = match paginate(&tasks, cursor.as_deref(), limits.page_size) {
                        Ok((page, Some(next))) => {
                            success(id, json!({ "tasks": page, "nextCursor": next }))
                        }
                        Ok((page, None)) => success(id, json!({ "tasks": page })),
                        Err(msg) => failure(id, -32602, msg),
                    };
                    if !session.reply(&reply) {
                        break;
                    }
                }
                Action::GetTask { id, task_id } => {
                    let reply = match lock_unpoisoned(&session.tasks).get_info(&task_id) {
                        Some(info) => success(id, info.to_json()),
                        None => failure(id, -32602, format!("unknown task: {task_id}")),
                    };
                    if !session.reply(&reply) {
                        break;
                    }
                }
                Action::TaskResult { id, task_id } => {
                    let resolved =
                        lock_unpoisoned(&session.tasks).resolve_or_wait(&task_id, id.clone());
                    match resolved {
                        Some(Ok(reply)) => {
                            if !session.reply(&reply) {
                                break;
                            }
                        }
                        Some(Err(())) => {
                            // Task is still working; worker/cancel/timeout resolves the waiter.
                        }
                        None => {
                            if !session.reply(&failure(
                                id,
                                -32602,
                                format!("unknown task: {task_id}"),
                            )) {
                                break;
                            }
                        }
                    }
                }
                Action::CancelTask { id, task_id } => {
                    let cancelled_task = lock_unpoisoned(&session.tasks).mark_cancelled(&task_id);
                    let reply = match cancelled_task {
                        Some((request_key, info, waiters)) => {
                            cancel(session, &request_key);
                            for waiter_reply in waiters {
                                session.reply(&waiter_reply);
                            }
                            session
                                .reply(&notification("notifications/tasks/status", info.to_json()));
                            success(id, info.to_json())
                        }
                        None => failure(id, -32602, format!("unknown task: {task_id}")),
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
                    let task_id = if let Some(ttl) = call.task_ttl {
                        let info = lock_unpoisoned(&session.tasks).create(key.clone(), ttl);
                        let created = success(call.id.clone(), json!({ "task": info.to_json() }));
                        if !session.reply(&created) {
                            session.finish(&key);
                            break;
                        }
                        Some(info.task_id)
                    } else {
                        None
                    };
                    let deadline = Instant::now() + limits.queue_wait;
                    lock_unpoisoned(&session.queue).jobs.push_back(Job {
                        call,
                        key,
                        task_id,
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
            if is_cancelled() {
                session.complete_task(
                    job.task_id.as_deref(),
                    TaskStatus::Cancelled,
                    Some("cancelled".to_string()),
                    TaskOutcome::Result(tool_error("tool call cancelled")),
                );
                continue;
            }
            let call = job.call;
            let outcome = self.execute_call(
                &call.tool,
                &call.arguments,
                call.progress_token.as_ref(),
                limits,
                Some(session),
                &is_cancelled,
            );
            if let Some(task_id) = job.task_id.as_deref() {
                match outcome {
                    Ok(result) if is_cancelled() => {
                        session.complete_task(
                            Some(task_id),
                            TaskStatus::Cancelled,
                            Some("cancelled".to_string()),
                            TaskOutcome::Result(result),
                        );
                    }
                    Ok(result) => {
                        let is_err = result["isError"] == Value::Bool(true);
                        let status = if is_err {
                            TaskStatus::Failed
                        } else {
                            TaskStatus::Completed
                        };
                        session.complete_task(
                            Some(task_id),
                            status,
                            None,
                            TaskOutcome::Result(result),
                        );
                    }
                    Err((code, message)) => {
                        session.complete_task(
                            Some(task_id),
                            TaskStatus::Failed,
                            Some(message.clone()),
                            TaskOutcome::RpcError { code, message },
                        );
                    }
                }
            } else if !is_cancelled() {
                let reply = match outcome {
                    Ok(result) => success(call.id, result),
                    Err((code, msg)) => failure(call.id, code, msg),
                };
                session.reply(&reply);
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
    let mut removed_task = None;
    queue.jobs.retain(|job| {
        if job.key == key {
            removed_task = job.task_id.clone();
            false
        } else {
            true
        }
    });
    let removed = queue.jobs.len() != before;
    drop(queue);
    if removed {
        session.finish(key);
        session.complete_task(
            removed_task.as_deref(),
            TaskStatus::Cancelled,
            Some("cancelled".to_string()),
            TaskOutcome::Result(tool_error("tool call cancelled")),
        );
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
                let msg = format!("MCP tool queue wait exceeded {} ms", queue_wait.as_millis());
                session.log(
                    LogLevel::Warning,
                    "fission.mcp.queue",
                    json!({
                        "event": "queue_timeout",
                        "tool": job.call.tool,
                        "queue_wait_ms": queue_wait.as_millis(),
                    }),
                );
                if let Some(task_id) = job.task_id.as_deref() {
                    session.complete_task(
                        Some(task_id),
                        TaskStatus::Failed,
                        Some(msg.clone()),
                        TaskOutcome::Result(tool_error(msg)),
                    );
                } else {
                    session.reply(&success(job.call.id, tool_error(msg)));
                }
            }
        }
    }
}

fn write_message<W: Write>(out: &Mutex<OutputSink<W>>, message: &Value) -> Result<()> {
    let mut sink = lock_unpoisoned(out);
    let OutputSink { writer, buf } = &mut *sink;
    buf.clear();
    serde_json::to_writer(&mut *buf, message)?;
    buf.push(b'\n');
    let write_res = writer.write_all(buf).and_then(|()| writer.flush());
    if buf.capacity() > MAX_RETAINED_WRITE_BUF_BYTES {
        buf.clear();
        buf.shrink_to(MAX_RETAINED_WRITE_BUF_BYTES);
    }
    write_res?;
    Ok(())
}

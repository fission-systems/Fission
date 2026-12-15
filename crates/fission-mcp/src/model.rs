//! Typed MCP capability, logging, resource, prompt, completion, and task contracts.

use serde_json::{Value, json};

/// Maximum completion values returned in one `completion/complete` response per MCP spec.
pub const MAX_COMPLETION_VALUES: usize = 100;

/// Server capabilities advertised during `initialize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerCapabilities {
    pub tools: bool,
    pub resources: bool,
    pub prompts: bool,
    pub completions: bool,
    pub logging: bool,
    pub tasks: bool,
}

impl Default for ServerCapabilities {
    fn default() -> Self {
        Self {
            tools: true,
            resources: false,
            prompts: false,
            completions: false,
            logging: false,
            tasks: false,
        }
    }
}

impl ServerCapabilities {
    pub(crate) fn to_json(self) -> Value {
        let mut caps = serde_json::Map::new();
        if self.tools {
            caps.insert("tools".to_string(), json!({ "listChanged": false }));
        }
        if self.resources {
            caps.insert(
                "resources".to_string(),
                json!({ "subscribe": false, "listChanged": false }),
            );
        }
        if self.prompts {
            caps.insert("prompts".to_string(), json!({ "listChanged": false }));
        }
        if self.completions {
            caps.insert("completions".to_string(), json!({}));
        }
        if self.logging {
            caps.insert("logging".to_string(), json!({}));
        }
        if self.tasks {
            caps.insert(
                "tasks".to_string(),
                json!({
                    "list": {},
                    "cancel": {},
                    "requests": { "tools": { "call": {} } },
                }),
            );
        }
        Value::Object(caps)
    }
}

/// MCP RFC-5424 severity levels used by `logging/setLevel` and `notifications/message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Debug = 0,
    Info = 1,
    Notice = 2,
    Warning = 3,
    Error = 4,
    Critical = 5,
    Alert = 6,
    Emergency = 7,
}

impl LogLevel {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "notice" => Some(Self::Notice),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "critical" => Some(Self::Critical),
            "alert" => Some(Self::Alert),
            "emergency" => Some(Self::Emergency),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
            Self::Alert => "alert",
            Self::Emergency => "emergency",
        }
    }
}

/// A read-only MCP resource entry returned by `resources/list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub uri: String,
    pub name: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub mime_type: Option<String>,
}

impl Resource {
    pub(crate) fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("uri".to_string(), json!(self.uri));
        obj.insert("name".to_string(), json!(self.name));
        if let Some(title) = &self.title {
            obj.insert("title".to_string(), json!(title));
        }
        if let Some(description) = &self.description {
            obj.insert("description".to_string(), json!(description));
        }
        if let Some(mime_type) = &self.mime_type {
            obj.insert("mimeType".to_string(), json!(mime_type));
        }
        Value::Object(obj)
    }
}

/// A parameterized MCP resource template returned by `resources/templates/list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceTemplate {
    pub uri_template: String,
    pub name: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub mime_type: Option<String>,
}

impl ResourceTemplate {
    pub(crate) fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("uriTemplate".to_string(), json!(self.uri_template));
        obj.insert("name".to_string(), json!(self.name));
        if let Some(title) = &self.title {
            obj.insert("title".to_string(), json!(title));
        }
        if let Some(description) = &self.description {
            obj.insert("description".to_string(), json!(description));
        }
        if let Some(mime_type) = &self.mime_type {
            obj.insert("mimeType".to_string(), json!(mime_type));
        }
        Value::Object(obj)
    }
}

/// Content item returned by `resources/read`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceContents {
    pub uri: String,
    pub mime_type: Option<String>,
    pub text: Option<String>,
}

impl ResourceContents {
    pub fn text(uri: impl Into<String>, mime_type: Option<&str>, text: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            mime_type: mime_type.map(str::to_string),
            text: Some(text.into()),
        }
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("uri".to_string(), json!(self.uri));
        if let Some(mime_type) = &self.mime_type {
            obj.insert("mimeType".to_string(), json!(mime_type));
        }
        if let Some(text) = &self.text {
            obj.insert("text".to_string(), json!(text));
        }
        Value::Object(obj)
    }
}

/// Failure when reading a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceError {
    /// Mapped to MCP `-32002` (Resource not found).
    NotFound(String),
    /// Mapped to JSON-RPC `-32603` (Internal error).
    Internal(String),
}

/// An argument accepted by an MCP prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptArgument {
    pub name: String,
    pub description: Option<String>,
    pub required: bool,
}

impl PromptArgument {
    pub(crate) fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("name".to_string(), json!(self.name));
        if let Some(description) = &self.description {
            obj.insert("description".to_string(), json!(description));
        }
        obj.insert("required".to_string(), json!(self.required));
        Value::Object(obj)
    }
}

/// An MCP prompt template returned by `prompts/list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub name: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub arguments: Vec<PromptArgument>,
}

impl Prompt {
    pub(crate) fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("name".to_string(), json!(self.name));
        if let Some(title) = &self.title {
            obj.insert("title".to_string(), json!(title));
        }
        if let Some(description) = &self.description {
            obj.insert("description".to_string(), json!(description));
        }
        if !self.arguments.is_empty() {
            let args: Vec<Value> = self.arguments.iter().map(PromptArgument::to_json).collect();
            obj.insert("arguments".to_string(), Value::Array(args));
        }
        Value::Object(obj)
    }
}

/// Role of a message returned by `prompts/get`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptRole {
    User,
    Assistant,
}

impl PromptRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
        }
    }
}

/// One message in a `prompts/get` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptMessage {
    pub role: PromptRole,
    pub text: String,
}

impl PromptMessage {
    pub fn user(text: impl Into<String>) -> Self {
        Self {
            role: PromptRole::User,
            text: text.into(),
        }
    }

    pub fn assistant(text: impl Into<String>) -> Self {
        Self {
            role: PromptRole::Assistant,
            text: text.into(),
        }
    }

    pub(crate) fn to_json(&self) -> Value {
        json!({
            "role": self.role.as_str(),
            "content": { "type": "text", "text": self.text },
        })
    }
}

/// Result returned by `ToolRunner::get_prompt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptResult {
    pub description: Option<String>,
    pub messages: Vec<PromptMessage>,
}

impl PromptResult {
    pub(crate) fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        if let Some(description) = &self.description {
            obj.insert("description".to_string(), json!(description));
        }
        let messages: Vec<Value> = self.messages.iter().map(PromptMessage::to_json).collect();
        obj.insert("messages".to_string(), Value::Array(messages));
        Value::Object(obj)
    }
}

/// Failure when resolving an MCP prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptError {
    UnknownPrompt(String),
    InvalidArguments(String),
}

/// Reference target for `completion/complete`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionRef {
    Prompt { name: String },
    Resource { uri: String },
}

/// Argument name and partial value supplied to `completion/complete`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionArgument {
    pub name: String,
    pub value: String,
}

/// Completion suggestions returned by `ToolRunner::complete`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompletionResult {
    pub values: Vec<String>,
    pub total: Option<usize>,
    pub has_more: bool,
}

impl CompletionResult {
    /// Build a completion result, capping `values` at [`MAX_COMPLETION_VALUES`].
    pub fn from_values(mut values: Vec<String>) -> Self {
        let total = values.len();
        let has_more = total > MAX_COMPLETION_VALUES;
        values.truncate(MAX_COMPLETION_VALUES);
        Self {
            values,
            total: Some(total),
            has_more,
        }
    }

    pub(crate) fn to_json(&self) -> Value {
        let limit = self.values.len().min(MAX_COMPLETION_VALUES);
        let has_more = self.has_more || self.values.len() > MAX_COMPLETION_VALUES;
        let mut completion = serde_json::Map::new();
        completion.insert("values".to_string(), json!(&self.values[..limit]));
        if let Some(total) = self.total {
            completion.insert("total".to_string(), json!(total));
        }
        completion.insert("hasMore".to_string(), json!(has_more));
        json!({ "completion": Value::Object(completion) })
    }
}

/// Lifecycle state of an MCP task (`tasks/*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Working,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Working)
    }
}

/// Metadata for a task tracked by `Server` (`tasks/get`, `tasks/list`, `tasks/cancel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskInfo {
    pub task_id: String,
    pub status: TaskStatus,
    pub status_message: Option<String>,
    pub created_at: String,
    pub last_updated_at: String,
    pub ttl: Option<u64>,
    pub poll_interval: Option<u64>,
}

impl TaskInfo {
    pub(crate) fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("taskId".to_string(), json!(self.task_id));
        obj.insert("status".to_string(), json!(self.status.as_str()));
        if let Some(msg) = &self.status_message {
            obj.insert("statusMessage".to_string(), json!(msg));
        }
        obj.insert("createdAt".to_string(), json!(self.created_at));
        obj.insert("lastUpdatedAt".to_string(), json!(self.last_updated_at));
        obj.insert("ttl".to_string(), json!(self.ttl));
        if let Some(poll) = self.poll_interval {
            obj.insert("pollInterval".to_string(), json!(poll));
        }
        Value::Object(obj)
    }
}

//! Typed MCP capability, logging, resource, and prompt contracts.

use serde_json::{Value, json};

/// Server capabilities advertised during `initialize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerCapabilities {
    pub tools: bool,
    pub resources: bool,
    pub prompts: bool,
    pub logging: bool,
}

impl Default for ServerCapabilities {
    fn default() -> Self {
        Self {
            tools: true,
            resources: false,
            prompts: false,
            logging: false,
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
        if self.logging {
            caps.insert("logging".to_string(), json!({}));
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

//! Fission logging and diagnostics utilities.
//!
//! The canonical tracing subscriber is assembled here so CLI, automation, and
//! worker entrypoints all share the same output, file logging, and span-aware
//! error context behavior.
//!
//! On `wasm32` targets, file-based logging is unavailable (no filesystem / no
//! symlink support). All public entry-points become no-ops so that WASM builds
//! of the decompiler core compile without modification.

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::{Once, OnceLock};

    use crate::config::LogConfig;
    use crate::config::LogLevel as ConfigLogLevel;
    use crate::core::log_file::{NonBlocking, WorkerGuard};
    use tracing_subscriber::fmt::format::FmtSpan;
    use tracing_subscriber::fmt::writer::{BoxMakeWriter, MakeWriterExt};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::{EnvFilter, Registry, fmt, util::SubscriberInitExt};

    pub use tracing::Level as LogLevel;

    static TRACING_INIT: Once = Once::new();
    static ERROR_CALLSITE_HOOK: OnceLock<ErrorCallsiteHook> = OnceLock::new();
    static FILE_LOGGING_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();
    static LOG_GUARDS: OnceLock<Vec<WorkerGuard>> = OnceLock::new();

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LoggingMode {
        ConsoleOnly,
        ConsoleAndFile,
        FileOnly,
    }

    impl LoggingMode {
        fn console_enabled(self) -> bool {
            matches!(self, Self::ConsoleOnly | Self::ConsoleAndFile)
        }

        fn file_enabled(self) -> bool {
            matches!(self, Self::ConsoleAndFile | Self::FileOnly)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LoggingFormat {
        Compact,
        Json,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LoggingTargets {
        Hidden,
        Visible,
    }

    impl LoggingTargets {
        fn enabled(self) -> bool {
            matches!(self, Self::Visible)
        }
    }

    #[derive(Debug, Clone)]
    pub struct LoggingOptions {
        pub level: String,
        pub mode: LoggingMode,
        pub format: LoggingFormat,
        pub file_path: Option<PathBuf>,
        pub targets: LoggingTargets,
        pub include_timestamp: bool,
        pub include_span_events: bool,
    }

    impl LoggingOptions {
        pub fn new(level: impl Into<String>) -> Self {
            Self {
                level: level.into(),
                mode: LoggingMode::ConsoleOnly,
                format: LoggingFormat::Compact,
                file_path: None,
                targets: LoggingTargets::Hidden,
                include_timestamp: true,
                include_span_events: false,
            }
        }

        pub fn from_config(config: &LogConfig) -> Self {
            Self::from_config_with_override(config, FILE_LOGGING_OVERRIDE.get().cloned())
        }

        fn from_config_with_override(config: &LogConfig, override_path: Option<PathBuf>) -> Self {
            let env_file_path = std::env::var("FISSION_LOG_FILE")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(PathBuf::from);
            let file_path = env_file_path
                .or_else(|| {
                    (config.file_enabled && !config.file_path.is_empty())
                        .then(|| PathBuf::from(config.file_path.clone()))
                })
                .or(override_path);
            let mode = match (config.console_enabled, file_path.is_some()) {
                (true, true) => LoggingMode::ConsoleAndFile,
                (true, false) => LoggingMode::ConsoleOnly,
                (false, true) => LoggingMode::FileOnly,
                (false, false) => LoggingMode::ConsoleOnly,
            };
            Self {
                level: config_log_level_to_directive(config.level).to_string(),
                mode,
                format: LoggingFormat::Compact,
                file_path,
                targets: if config.include_target {
                    LoggingTargets::Visible
                } else {
                    LoggingTargets::Hidden
                },
                include_timestamp: config.include_timestamp,
                include_span_events: false,
            }
        }

        pub fn with_file_path(mut self, path: impl Into<PathBuf>) -> Self {
            self.file_path = Some(path.into());
            self.mode = match self.mode {
                LoggingMode::ConsoleOnly => LoggingMode::ConsoleAndFile,
                LoggingMode::ConsoleAndFile => LoggingMode::ConsoleAndFile,
                LoggingMode::FileOnly => LoggingMode::FileOnly,
            };
            self
        }
    }

    fn tracing_level_to_directive(level: tracing::Level) -> &'static str {
        match level {
            tracing::Level::TRACE => "trace",
            tracing::Level::DEBUG => "debug",
            tracing::Level::INFO => "info",
            tracing::Level::WARN => "warn",
            tracing::Level::ERROR => "error",
        }
    }

    fn config_log_level_to_directive(level: ConfigLogLevel) -> &'static str {
        match level {
            ConfigLogLevel::Trace => "trace",
            ConfigLogLevel::Debug => "debug",
            ConfigLogLevel::Info => "info",
            ConfigLogLevel::Warn => "warn",
            ConfigLogLevel::Error => "error",
        }
    }

    fn resolve_file_path(options: &LoggingOptions) -> Option<PathBuf> {
        options
            .file_path
            .clone()
            .or_else(|| FILE_LOGGING_OVERRIDE.get().cloned())
    }

    fn span_events(enabled: bool) -> FmtSpan {
        if enabled {
            FmtSpan::NEW | FmtSpan::CLOSE
        } else {
            FmtSpan::NONE
        }
    }

    fn log_file_dir(path: &Path) -> &Path {
        match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        }
    }

    fn build_file_writer(path: &Path) -> io::Result<(NonBlocking, WorkerGuard)> {
        let dir = log_file_dir(path);
        fs::create_dir_all(dir)?;
        let file_name = path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "log file path has no name")
        })?;
        crate::core::log_file::non_blocking_daily(dir, &file_name.to_string_lossy())
    }

    fn build_make_writer(options: &LoggingOptions, guards: &mut Vec<WorkerGuard>) -> BoxMakeWriter {
        let resolved_path = resolve_file_path(options);
        let file_writer = if options.mode.file_enabled() || resolved_path.is_some() {
            resolved_path.and_then(|path| match build_file_writer(&path) {
                Ok((writer, guard)) => {
                    guards.push(guard);
                    Some(writer)
                }
                Err(error) => {
                    eprintln!(
                        "[fission-core] file logging disabled: {} ({error})",
                        path.display()
                    );
                    None
                }
            })
        } else {
            None
        };

        match (options.mode.console_enabled(), file_writer) {
            (true, Some(file)) => BoxMakeWriter::new(std::io::stderr.and(file)),
            (true, None) => BoxMakeWriter::new(std::io::stderr),
            (false, Some(file)) => BoxMakeWriter::new(file),
            (false, None) => BoxMakeWriter::new(std::io::sink),
        }
    }

    /// Receives the static callsite metadata (target, file, line) of every
    /// `ERROR` tracing event that passes the subscriber's filter.
    ///
    /// The hook gets the callsite and nothing else: the event's message and
    /// fields are never visited, so text formatted from analyzed data cannot
    /// reach it. Opt-in error reporting (`fission-cli`'s `sentry` feature)
    /// is the only intended consumer.
    pub type ErrorCallsiteHook = fn(&'static tracing::Metadata<'static>);

    /// Install the [`ErrorCallsiteHook`]. Call before the first
    /// `init_with_options`; the subscriber is built once and reads the hook
    /// then. Returns `false` if a hook was already installed.
    pub fn set_error_callsite_hook(hook: ErrorCallsiteHook) -> bool {
        ERROR_CALLSITE_HOOK.set(hook).is_ok()
    }

    /// Forwards `ERROR` callsites to an [`ErrorCallsiteHook`].
    struct ErrorCallsiteLayer(ErrorCallsiteHook);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for ErrorCallsiteLayer {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let metadata = event.metadata();
            if *metadata.level() == tracing::Level::ERROR {
                (self.0)(metadata);
            }
        }
    }

    /// Build an [`EnvFilter`] from `RUST_LOG` when set and parseable; otherwise `default_filter`
    /// (e.g. `"warn"`, `"info"`).
    pub fn env_filter_from_rust_log_or_default(default_filter: &str) -> EnvFilter {
        match std::env::var("RUST_LOG") {
            Ok(s) if !s.is_empty() => {
                EnvFilter::try_new(&s).unwrap_or_else(|_| EnvFilter::new(default_filter))
            }
            _ => EnvFilter::new(default_filter),
        }
    }

    /// Idempotent tracing subscriber setup (first successful init wins).
    pub fn init_with_options(options: LoggingOptions) {
        TRACING_INIT.call_once(move || {
            let env_filter = env_filter_from_rust_log_or_default(&options.level);
            let mut guards = Vec::new();
            let writer = build_make_writer(&options, &mut guards);
            let _ = LOG_GUARDS.set(guards);
            let show_target = options.targets.enabled();
            let span_events = span_events(options.include_span_events);

            let registry = Registry::default()
                .with(env_filter)
                .with(ERROR_CALLSITE_HOOK.get().copied().map(ErrorCallsiteLayer));
            let _ = match (options.format, options.include_timestamp) {
                (LoggingFormat::Compact, true) => registry
                    .with(
                        fmt::layer()
                            .compact()
                            .with_ansi(!matches!(options.mode, LoggingMode::FileOnly))
                            .with_target(show_target)
                            .with_span_events(span_events)
                            .with_writer(writer),
                    )
                    .try_init(),
                (LoggingFormat::Compact, false) => registry
                    .with(
                        fmt::layer()
                            .compact()
                            .with_ansi(!matches!(options.mode, LoggingMode::FileOnly))
                            .with_target(show_target)
                            .with_span_events(span_events)
                            .without_time()
                            .with_writer(writer),
                    )
                    .try_init(),
                (LoggingFormat::Json, true) => registry
                    .with(
                        fmt::layer()
                            .json()
                            .with_ansi(false)
                            .with_target(show_target)
                            .with_span_events(span_events)
                            .with_writer(writer),
                    )
                    .try_init(),
                (LoggingFormat::Json, false) => registry
                    .with(
                        fmt::layer()
                            .json()
                            .with_ansi(false)
                            .with_target(show_target)
                            .with_span_events(span_events)
                            .without_time()
                            .with_writer(writer),
                    )
                    .try_init(),
            };
        });
    }

    /// Idempotent tracing setup that honors `RUST_LOG` and uses compact console output.
    pub fn try_init_tracing(default_filter: &str) {
        init_with_options(LoggingOptions::new(default_filter));
    }

    /// Initialize the logger with a minimum log level.
    pub fn init(level: LogLevel) {
        try_init_tracing(tracing_level_to_directive(level));
    }

    /// Initialize logger from [`LogConfig`].
    pub fn init_from_config(config: &LogConfig) {
        init_with_options(LoggingOptions::from_config(config));
    }

    /// Initialize logger using global [`crate::CONFIG`].
    pub fn init_from_global_config() {
        init_from_config(&crate::CONFIG.logging);
    }

    /// Configure a file sink before the shared subscriber is initialized.
    pub fn enable_file_logging(path: &str) -> io::Result<()> {
        FILE_LOGGING_OVERRIDE.set(PathBuf::from(path)).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "file logging already configured",
            )
        })
    }

    /// Dynamic post-init file logging is intentionally unsupported.
    pub fn disable_file_logging() {}

    /// The innermost span this thread is in, rendered for boundary error
    /// context as `   0: <target>::<name>` plus its source location, or an
    /// empty string outside any span. At the CLI's error boundaries every
    /// span guard has already been dropped, so this is normally empty.
    pub fn capture_span_trace() -> String {
        let span = tracing::Span::current();
        let Some(meta) = span.metadata() else {
            return String::new();
        };
        let mut out = format!("   0: {}::{}", meta.target(), meta.name());
        if let (Some(file), Some(line)) = (meta.file(), meta.line()) {
            out.push_str(&format!("\n             at {file}:{line}"));
        }
        out
    }

    /// The span trace as error context, or `None` when there is nothing to say.
    ///
    /// Attaching it unconditionally made every ordinary failure read as a
    /// diagnostic dump: an operator who typed a wrong address got
    ///
    /// ```text
    ///   × span trace:
    ///   │ : unable to read bytes at 0xdeadbeef
    /// ```
    ///
    /// -- the heading first, the reason second, behind a colon standing in for
    /// the empty trace. Most failures have no spans open, and those should
    /// just say what went wrong.
    pub fn span_trace_context() -> Option<String> {
        let rendered = capture_span_trace();
        (!rendered.trim().is_empty()).then(|| format!("span trace:\n{rendered}"))
    }

    // Legacy wrappers kept for backward compatibility.
    #[track_caller]
    pub fn trace(message: &str) {
        tracing::trace!("{}", message);
    }

    #[track_caller]
    pub fn debug(message: &str) {
        tracing::debug!("{}", message);
    }

    #[track_caller]
    pub fn info(message: &str) {
        tracing::info!("{}", message);
    }

    #[track_caller]
    pub fn warn(message: &str) {
        tracing::warn!("{}", message);
    }

    #[track_caller]
    pub fn error(message: &str) {
        tracing::error!("{}", message);
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn env_filter_falls_back_when_rust_log_empty() {
            // SAFETY: The only test in this crate that writes `RUST_LOG`; its readers in Rust go
            // through `std::env::var`, which `std` serializes with `set_var`. This does not exclude
            // a C-level `getenv` on another test thread, and no test here is known to make one.
            unsafe { std::env::set_var("RUST_LOG", "") };
            let filter = env_filter_from_rust_log_or_default("warn");
            assert_eq!(
                format!("{filter:?}"),
                format!("{:?}", EnvFilter::new("warn"))
            );
            // SAFETY: Same as the `set_var` above: the only writer of `RUST_LOG` in this crate's
            // tests.
            unsafe { std::env::remove_var("RUST_LOG") };
        }

        static SEEN: std::sync::Mutex<Vec<(&'static str, Option<u32>)>> =
            std::sync::Mutex::new(Vec::new());

        fn record_callsite(metadata: &'static tracing::Metadata<'static>) {
            SEEN.lock()
                .unwrap()
                .push((metadata.target(), metadata.line()));
        }

        #[test]
        fn error_callsite_layer_sees_only_error_callsites() {
            use tracing_subscriber::layer::SubscriberExt;
            let subscriber = Registry::default().with(ErrorCallsiteLayer(record_callsite));
            let line = tracing::subscriber::with_default(subscriber, || {
                let secret = "decrypt_license_key";
                tracing::warn!("not an error {secret}");
                let line = line!() + 1;
                tracing::error!(field = secret, "failed on {secret}");
                line
            });
            let seen = SEEN.lock().unwrap().clone();
            assert_eq!(seen, vec![(module_path!(), Some(line))]);
        }

        #[test]
        fn logging_init_is_idempotent() {
            init_with_options(LoggingOptions::new("warn"));
            init_with_options(LoggingOptions::new("info"));
        }

        fn assert_capture_span_trace_in_info_span() {
            let subscriber = Registry::default().with(EnvFilter::new("info"));
            tracing::subscriber::with_default(subscriber, || {
                let span = tracing::info_span!("logging_test_span");
                {
                    let _entered = span.enter();
                    let trace = capture_span_trace();
                    assert!(trace.contains("logging_test_span"), "{trace}");
                    assert!(span_trace_context().is_some());
                }
                // Outside the span there is nothing to report.
                assert_eq!(capture_span_trace(), "");
                assert_eq!(span_trace_context(), None);
            });
        }

        #[test]
        fn capture_span_trace_is_available() {
            assert_capture_span_trace_in_info_span();
        }

        #[test]
        fn capture_span_trace_is_available_after_warn_global_init() {
            init_with_options(LoggingOptions::new("warn"));
            assert_capture_span_trace_in_info_span();
        }

        #[test]
        fn from_config_honors_file_override_and_bare_filename_parent() {
            let mut cfg = LogConfig::default();
            cfg.file_enabled = false;
            cfg.console_enabled = true;

            let opts = LoggingOptions::from_config_with_override(
                &cfg,
                Some(PathBuf::from("override.log")),
            );
            assert_eq!(opts.mode, LoggingMode::ConsoleAndFile);
            assert_eq!(opts.file_path.as_deref(), Some(Path::new("override.log")));

            assert_eq!(log_file_dir(Path::new("fission.log")), Path::new("."));
            assert_eq!(
                log_file_dir(Path::new("/tmp/logs/fission.log")),
                Path::new("/tmp/logs")
            );
        }
    }
} // end mod native

#[cfg(not(target_arch = "wasm32"))]
pub use native::*;

// ── WASM stubs ───────────────────────────────────────────────────────────────
// On wasm32, tracing-appender / tracing-subscriber are unavailable.
// Provide no-op versions of the public surface so callers compile unchanged.

#[cfg(target_arch = "wasm32")]
pub use tracing::Level as LogLevel;

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoggingMode {
    ConsoleOnly,
    ConsoleAndFile,
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone)]
pub struct LoggingOptions {
    pub level: String,
    /// Kept so callers set it as on native; there is no subscriber to honour it.
    pub include_span_events: bool,
}

#[cfg(target_arch = "wasm32")]
impl LoggingOptions {
    pub fn new(level: impl Into<String>) -> Self {
        Self {
            level: level.into(),
            include_span_events: false,
        }
    }
    pub fn with_mode(self, _mode: LoggingMode) -> Self {
        self
    }
    pub fn with_file(self, _path: impl Into<std::path::PathBuf>) -> Self {
        self
    }
    /// The native options read the level, sinks and file from the config;
    /// a wasm build has no sink to choose, so only the level carries over.
    pub fn from_config(config: &crate::core::config::LogConfig) -> Self {
        Self::new(config.level.to_string())
    }
}

#[cfg(target_arch = "wasm32")]
pub fn init_with_options(_opts: LoggingOptions) {}

#[cfg(target_arch = "wasm32")]
pub fn init_logging() {}

/// See the native `ErrorCallsiteHook`; WASM builds have no subscriber.
#[cfg(target_arch = "wasm32")]
pub type ErrorCallsiteHook = fn(&'static tracing::Metadata<'static>);

#[cfg(target_arch = "wasm32")]
pub fn set_error_callsite_hook(_hook: ErrorCallsiteHook) -> bool {
    false
}

#[cfg(target_arch = "wasm32")]
pub fn capture_span_trace() -> Option<String> {
    None
}

/// See the native `span_trace_context`; WASM builds record no spans.
#[cfg(target_arch = "wasm32")]
pub fn span_trace_context() -> Option<String> {
    None
}

#[cfg(target_arch = "wasm32")]
pub fn info(msg: &str) {
    tracing::info!("{}", msg);
}
#[cfg(target_arch = "wasm32")]
pub fn warn(msg: &str) {
    tracing::warn!("{}", msg);
}
#[cfg(target_arch = "wasm32")]
pub fn error(msg: &str) {
    tracing::error!("{}", msg);
}
#[cfg(target_arch = "wasm32")]
pub fn debug(msg: &str) {
    tracing::debug!("{}", msg);
}

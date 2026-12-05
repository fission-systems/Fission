//! Loopback Streamable HTTP with a per-call Linux namespace.

use super::{ArgvError, ChildCommand, MAX_MESSAGE_BYTES, Server, ToolRunner, call_concurrency};
use crate::sdk::Handler;
use anyhow::{Context, Result, bail, ensure};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::{Map, Value};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

const BWRAP: &str = "/usr/bin/bwrap";
const PRLIMIT: &str = "/usr/bin/prlimit";
const INPUTS: &str = "/inputs";
const WORKER: &str = "/worker/fission_cli";
const TOKEN_LEN: usize = 64;
const MAX_INPUT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HTTP_REQUESTS: usize = 16;

pub struct HttpConfig {
    pub port: u16,
    pub root: PathBuf,
    pub token_file: PathBuf,
}

struct HttpAccess {
    bearer: Box<[u8]>,
    requests: Semaphore,
    deadline: Duration,
}

impl<R: ToolRunner + Send + 'static> Server<R> {
    /// Listen on IPv4 loopback for a local TLS reverse proxy.
    pub fn serve_http(self, config: HttpConfig) -> Result<()> {
        ensure!(
            config.port != 0,
            "the HTTP listener requires an explicit nonzero port"
        );
        let root = config
            .root
            .canonicalize()
            .context("cannot resolve the HTTP input root")?;
        ensure!(
            root.is_dir() && root != Path::new("/"),
            "invalid HTTP input directory"
        );
        let token_path = config
            .token_file
            .canonicalize()
            .context("cannot resolve the token file")?;
        ensure!(
            !token_path.starts_with(&root)
                && ["/usr/lib", "/usr/lib64", "/usr/lib32"]
                    .iter()
                    .all(|base| !token_path.starts_with(base)),
            "the token file must be outside the directories mounted in a worker"
        );
        let bearer = read_bearer(&token_path)?;
        let timeout = self.child.timeout.min(Duration::from_secs(120));
        let child = isolated_worker(&root, &self.child.program, timeout)?;
        let handler = Handler::new(
            Server {
                runner: ScopedTools {
                    root,
                    inner: self.runner,
                },
                child,
                info: self.info,
            },
            call_concurrency(std::thread::available_parallelism().map_or(1, |count| count.get())),
        )?;
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, config.port);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            let settings = StreamableHttpServerConfig::default()
                .with_legacy_session_mode(false)
                .with_json_response(true)
                .with_allowed_hosts([address.to_string()])
                .enforce_origin_validation()
                .with_max_request_body_bytes(MAX_MESSAGE_BYTES);
            let stop = settings.cancellation_token.clone();
            let service = StreamableHttpService::new(
                move || Ok(handler.clone()),
                Arc::new(NeverSessionManager::default()),
                settings,
            );
            let app = axum::Router::new().route_service("/mcp", service).layer(
                middleware::from_fn_with_state(
                    Arc::new(HttpAccess {
                        bearer,
                        requests: Semaphore::new(MAX_HTTP_REQUESTS),
                        deadline: timeout + Duration::from_secs(15),
                    }),
                    authenticate,
                ),
            );
            let listener = tokio::net::TcpListener::bind(address).await?;
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            eprintln!("fission MCP HTTP listening on {address}/mcp");
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = terminate.recv() => {}
                    }
                    stop.cancel();
                })
                .await?;
            Ok(())
        })
    }
}

fn read_bearer(path: &Path) -> Result<Box<[u8]>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .context("cannot open the HTTP token file")?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid takes no arguments and only queries process identity.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        metadata.is_file() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
        "HTTP token file must be a regular file owned by the server user with no group or other permissions"
    );
    let mut token = Vec::new();
    file.take((TOKEN_LEN + 2) as u64).read_to_end(&mut token)?;
    if token.ends_with(b"\n") {
        token.pop();
    }
    ensure!(
        token.len() == TOKEN_LEN && token.iter().all(u8::is_ascii_hexdigit),
        "HTTP token must contain exactly 64 hexadecimal characters"
    );
    let mut bearer = b"Bearer ".to_vec();
    bearer.extend(token);
    Ok(bearer.into_boxed_slice())
}

async fn authenticate(
    State(state): State<Arc<HttpAccess>>,
    request: Request,
    next: Next,
) -> Response {
    let mut authorizations = request.headers().get_all(header::AUTHORIZATION).iter();
    let valid = authorizations
        .next()
        .is_some_and(|value| bool::from(state.bearer.as_ref().ct_eq(value.as_bytes())))
        && authorizations.next().is_none();
    if !valid {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    if request.method() != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response();
    }
    let Ok(_permit) = state.requests.try_acquire() else {
        return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "1")]).into_response();
    };
    let mut request = request;
    request.headers_mut().remove(header::AUTHORIZATION);
    let mut response = match tokio::time::timeout(state.deadline, next.run(request)).await {
        Ok(response) => response,
        Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

struct ScopedTools<R> {
    root: PathBuf,
    inner: R,
}

impl<R: ToolRunner> ToolRunner for ScopedTools<R> {
    fn tools(&self) -> Vec<Value> {
        let mut tools = self.inner.tools();
        for tool in &mut tools {
            tool["inputSchema"]["properties"]["binary"]["description"] =
                Value::String("Regular file path relative to the server's input directory".into());
        }
        tools
    }

    fn argv(&self, tool: &str, arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
        let mut scoped = arguments.clone();
        if let Some(Value::String(path)) = scoped.get_mut("binary") {
            *path = input_path(&self.root, path).map_err(ArgvError::InvalidArguments)?;
        }
        self.inner.argv(tool, &scoped)
    }

    fn dropped_item_fields(&self, tool: &str) -> &'static [&'static str] {
        self.inner.dropped_item_fields(tool)
    }
}

fn input_path(root: &Path, path: &str) -> Result<String, String> {
    let path = Path::new(path);
    let invalid =
        || "binary must be a regular file under the configured input directory".to_owned();
    let mut current = root.to_path_buf();
    for part in path.components() {
        let Component::Normal(part) = part else {
            return Err(invalid());
        };
        current.push(part);
        let metadata = fs::symlink_metadata(&current).map_err(|_| invalid())?;
        if metadata.is_symlink() {
            return Err(invalid());
        }
    }
    let metadata = fs::symlink_metadata(&current).map_err(|_| invalid())?;
    if !metadata.is_file() || metadata.len() > MAX_INPUT_BYTES {
        return Err(invalid());
    }
    let relative = current.strip_prefix(root).map_err(|_| invalid())?;
    let file = Path::new(INPUTS).join(relative);
    file.into_os_string().into_string().map_err(|_| invalid())
}

fn isolated_worker(root: &Path, executable: &Path, timeout: Duration) -> Result<ChildCommand> {
    ensure!(
        Path::new(BWRAP).is_file() && Path::new(PRLIMIT).is_file(),
        "isolated HTTP requires /usr/bin/bwrap and /usr/bin/prlimit"
    );
    ensure!(
        executable.is_absolute() && executable.is_file(),
        "invalid worker executable"
    );
    let mut args: Vec<OsString> = [
        "--as=2147483648:2147483648",
        "--cpu=120:120",
        "--core=0:0",
        "--nofile=128:128",
        "--fsize=67108864:67108864",
        "--",
        BWRAP,
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        "134217728",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        "/usr/lib",
        "/usr/lib",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/lib32",
        "/lib32",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "XDG_CACHE_HOME",
        "/tmp",
        "--chdir",
        "/tmp",
        "--ro-bind",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.extend([
        root.as_os_str().to_owned(),
        INPUTS.into(),
        "--ro-bind".into(),
        executable.as_os_str().to_owned(),
        WORKER.into(),
        "--".into(),
        WORKER.into(),
    ]);
    let mut probe = Command::new(PRLIMIT);
    probe.env_clear().args(&args).arg("--version");
    match super::output_until(&mut probe, Duration::from_secs(10), &|| false) {
        Ok(Some(output)) if output.status.success() => {}
        Ok(Some(output)) => bail!(
            "isolated HTTP worker preflight failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Ok(None) => bail!("isolated HTTP worker preflight timed out"),
        Err(error) => return Err(error).context("isolated HTTP worker preflight failed"),
    }
    args.extend(["--no-db", "--no-unpack", "--contract", "v1"].map(OsString::from));
    Ok(ChildCommand {
        program: PRLIMIT.into(),
        display_name: "isolated Fission worker".into(),
        leading_args: args,
        timeout,
        clear_environment: true,
    })
}

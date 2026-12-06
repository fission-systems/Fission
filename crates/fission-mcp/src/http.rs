//! Loopback Streamable HTTP with a per-call Linux namespace.

use super::{ArgvError, ChildCommand, MAX_MESSAGE_BYTES, Server, ToolRunner, call_concurrency};
use crate::sdk::Handler;
use anyhow::{Context, Result, bail, ensure};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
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
/// System library directories a worker sees read-only; the first must exist.
const MOUNTED_LIB_DIRS: [&str; 4] = ["/usr/lib", "/lib", "/lib64", "/lib32"];
/// Where a token file may not live: anything a worker could read, plus the
/// multilib directories some distributions bind into /lib64 and /lib32.
const TOKEN_FORBIDDEN_DIRS: [&str; 6] = [
    "/usr/lib",
    "/lib",
    "/lib64",
    "/lib32",
    "/usr/lib64",
    "/usr/lib32",
];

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
            token_outside_worker_mounts(&token_path, &root),
            "the token file must be outside the directories mounted in a worker"
        );
        let bearer = read_bearer(&token_path)?;
        let timeout = self.child.timeout.min(Duration::from_secs(120));
        let child = isolated_worker(
            Path::new(BWRAP),
            Path::new(PRLIMIT),
            &root,
            &self.child.program,
            timeout,
        )?;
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
            let (app, stop) = router(handler, address, bearer, timeout);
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
                    stop();
                })
                .await?;
            Ok(())
        })
    }
}

/// The `/mcp` route: bearer check, then rmcp's Host/Origin checks and the
/// stateless JSON service. The closure stops the service on shutdown.
fn router<R: ToolRunner + Send + 'static>(
    handler: Handler<R>,
    address: SocketAddrV4,
    bearer: Box<[u8]>,
    timeout: Duration,
) -> (axum::Router, impl FnOnce() + Send + 'static) {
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
    let app =
        axum::Router::new()
            .route_service("/mcp", service)
            .layer(middleware::from_fn_with_state(
                Arc::new(HttpAccess {
                    bearer,
                    requests: Semaphore::new(MAX_HTTP_REQUESTS),
                    deadline: timeout + Duration::from_secs(15),
                }),
                authenticate,
            ));
    (app, move || stop.cancel())
}

/// A token file under a directory bound into a worker could be read by any
/// tool call.
fn token_outside_worker_mounts(token: &Path, root: &Path) -> bool {
    !token.starts_with(root)
        && TOKEN_FORBIDDEN_DIRS
            .iter()
            .all(|dir| !token.starts_with(dir))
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
    if !authorized(&state.bearer, request.headers()) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    // rmcp's stateless service refuses other methods too; refusing here keeps
    // them off the request semaphore and out of the deadline.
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

/// Exactly one Authorization header, equal to the bearer in constant time
/// (`ct_eq` also returns false on a length mismatch).
fn authorized(bearer: &[u8], headers: &HeaderMap) -> bool {
    let mut authorizations = headers.get_all(header::AUTHORIZATION).iter();
    authorizations
        .next()
        .is_some_and(|value| bool::from(bearer.ct_eq(value.as_bytes())))
        && authorizations.next().is_none()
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
        // An unknown tool is a protocol error (-32602) whatever its
        // arguments, as over stdio: check it before scoping `binary`.
        if !self.inner.tools().iter().any(|known| known["name"] == tool) {
            return Err(ArgvError::UnknownTool(tool.to_owned()));
        }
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

fn isolated_worker(
    bwrap: &Path,
    prlimit: &Path,
    root: &Path,
    executable: &Path,
    timeout: Duration,
) -> Result<ChildCommand> {
    ensure!(
        bwrap.is_file() && prlimit.is_file(),
        "isolated HTTP requires {} and {}",
        bwrap.display(),
        prlimit.display()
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
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.push("--".into());
    args.push(bwrap.as_os_str().to_owned());
    args.extend(
        [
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
        ]
        .map(OsString::from),
    );
    for (index, dir) in MOUNTED_LIB_DIRS.into_iter().enumerate() {
        let bind = if index == 0 {
            "--ro-bind"
        } else {
            "--ro-bind-try"
        };
        args.extend([bind, dir, dir].map(OsString::from));
    }
    args.extend(
        [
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
        .map(OsString::from),
    );
    args.extend([
        root.as_os_str().to_owned(),
        INPUTS.into(),
        "--ro-bind".into(),
        executable.as_os_str().to_owned(),
        WORKER.into(),
        "--".into(),
        WORKER.into(),
    ]);
    let mut probe = Command::new(prlimit);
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
        program: prlimit.to_path_buf(),
        display_name: "isolated Fission worker".into(),
        leading_args: args,
        timeout,
        clear_environment: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ServerInfo;
    use axum::http::HeaderValue;
    use serde_json::json;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A fresh, canonical directory under the system temp directory.
    fn scratch_dir(name: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fission-mcp-http-{name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    fn write_private(path: &Path, contents: &str, mode: u32) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, contents.as_bytes()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn bearer() -> Box<[u8]> {
        format!("Bearer {TOKEN}").into_bytes().into_boxed_slice()
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn only_one_exact_bearer_header_is_authorized() {
        let bearer = bearer();
        let good = format!("Bearer {TOKEN}");
        assert!(authorized(&bearer, &headers(&[&good])));
        assert!(!authorized(&bearer, &headers(&[])), "missing");
        let wrong = format!("Bearer {}", TOKEN.replace('0', "1"));
        assert!(!authorized(&bearer, &headers(&[&wrong])), "wrong token");
        assert!(!authorized(&bearer, &headers(&[TOKEN])), "no scheme");
        assert!(
            !authorized(&bearer, &headers(&[&good[..good.len() - 1]])),
            "prefix"
        );
        assert!(
            !authorized(&bearer, &headers(&[&format!("{good}0")])),
            "longer"
        );
        assert!(!authorized(&bearer, &headers(&[&good, &good])), "duplicate");
        assert!(
            !authorized(&bearer, &headers(&[&good, "Bearer x"])),
            "a second header"
        );
    }

    #[test]
    fn input_paths_are_relative_regular_bounded_and_free_of_symlinks() {
        let root = scratch_dir("inputs");
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/a.elf"), b"\x7fELF").unwrap();
        assert_eq!(input_path(&root, "sub/a.elf").unwrap(), "/inputs/sub/a.elf");

        let outside = scratch_dir("outside");
        fs::write(outside.join("secret"), b"x").unwrap();
        symlink(outside.join("secret"), root.join("file-link")).unwrap();
        symlink(&outside, root.join("dir-link")).unwrap();
        symlink(root.join("sub"), root.join("inner-link")).unwrap();
        let big = fs::File::create(root.join("big")).unwrap();
        big.set_len(MAX_INPUT_BYTES + 1).unwrap();
        fs::File::create(root.join("limit"))
            .unwrap()
            .set_len(MAX_INPUT_BYTES)
            .unwrap();

        let absolute = outside.join("secret");
        for rejected in [
            absolute.to_str().unwrap(),
            "/etc/passwd",
            "../outside/secret",
            "sub/../sub/a.elf",
            "./sub/a.elf",
            ".",
            "",
            "sub",
            "file-link",
            "dir-link/secret",
            "inner-link/a.elf",
            "big",
            "missing",
        ] {
            assert!(
                input_path(&root, rejected).is_err(),
                "{rejected:?} was accepted"
            );
        }
        assert_eq!(input_path(&root, "limit").unwrap(), "/inputs/limit");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_fifo_is_not_an_input() {
        let root = scratch_dir("fifo");
        let fifo = std::ffi::CString::new(root.join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: mkfifo reads a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(input_path(&root, "pipe").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_token_file_must_be_private_hex_and_not_a_symlink() {
        let dir = scratch_dir("token");
        let path = |name: &str| dir.join(name);
        write_private(&path("ok"), TOKEN, 0o600);
        assert_eq!(read_bearer(&path("ok")).unwrap(), bearer());
        write_private(&path("newline"), &format!("{TOKEN}\n"), 0o400);
        assert_eq!(read_bearer(&path("newline")).unwrap(), bearer());

        write_private(&path("short"), &TOKEN[1..], 0o600);
        write_private(&path("long"), &format!("{TOKEN}0"), 0o600);
        write_private(&path("not-hex"), &TOKEN.replace('a', "g"), 0o600);
        write_private(&path("two-newlines"), &format!("{TOKEN}\n\n"), 0o600);
        write_private(&path("group"), TOKEN, 0o640);
        write_private(&path("other"), TOKEN, 0o604);
        symlink(path("ok"), path("link")).unwrap();
        fs::create_dir(path("dir")).unwrap();
        for rejected in [
            "short",
            "long",
            "not-hex",
            "two-newlines",
            "group",
            "other",
            "link",
            "dir",
            "missing",
        ] {
            assert!(
                read_bearer(&path(rejected)).is_err(),
                "{rejected} was accepted"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_token_file_must_be_outside_every_worker_mount() {
        let root = Path::new("/srv/inputs");
        assert!(token_outside_worker_mounts(
            Path::new("/etc/fission/token"),
            root
        ));
        for inside in [
            "/srv/inputs/token",
            "/srv/inputs/sub/token",
            "/usr/lib/token",
            "/usr/lib64/token",
            "/usr/lib32/token",
            "/lib/token",
            "/lib64/token",
            "/lib32/x/token",
        ] {
            assert!(
                !token_outside_worker_mounts(Path::new(inside), root),
                "{inside} was accepted"
            );
        }
        // Path prefixes, not string prefixes.
        assert!(token_outside_worker_mounts(
            Path::new("/library/token"),
            root
        ));
        for dir in MOUNTED_LIB_DIRS {
            assert!(TOKEN_FORBIDDEN_DIRS.contains(&dir), "{dir} is mounted");
        }
    }

    #[test]
    fn the_worker_preflight_refuses_missing_or_failing_tools() {
        let root = scratch_dir("preflight");
        let shell = Path::new("/bin/sh");
        let timeout = Duration::from_secs(5);
        let missing = isolated_worker(
            Path::new("/nonexistent/bwrap"),
            Path::new("/usr/bin/true"),
            &root,
            shell,
            timeout,
        )
        .unwrap_err();
        assert!(missing.to_string().contains("requires"), "{missing:#}");
        let failing = isolated_worker(
            Path::new("/usr/bin/true"),
            Path::new("/usr/bin/false"),
            &root,
            shell,
            timeout,
        )
        .unwrap_err();
        assert!(
            failing.to_string().contains("preflight failed"),
            "{failing:#}"
        );
        let relative = isolated_worker(
            Path::new("/usr/bin/true"),
            Path::new("/usr/bin/true"),
            &root,
            Path::new("sh"),
            timeout,
        )
        .unwrap_err();
        assert!(relative.to_string().contains("executable"), "{relative:#}");

        let worker = isolated_worker(
            Path::new("/usr/bin/true"),
            Path::new("/usr/bin/true"),
            &root,
            shell,
            timeout,
        )
        .unwrap();
        let args: Vec<&str> = worker
            .leading_args
            .iter()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        let bwrap = args.iter().position(|arg| *arg == "/usr/bin/true").unwrap();
        assert_eq!(args[bwrap - 1], "--", "prlimit options end before bwrap");
        for flag in [
            "--unshare-all",
            "--die-with-parent",
            "--clearenv",
            "--disable-userns",
        ] {
            assert!(args[bwrap..].contains(&flag), "{flag} missing: {args:?}");
        }
        let inputs = args
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == root.to_str().unwrap() && w[2] == INPUTS);
        assert!(inputs, "the input root is not bound read-only: {args:?}");
        assert!(worker.clear_environment);
        let _ = fs::remove_dir_all(&root);
    }

    struct OneTool;

    impl ToolRunner for OneTool {
        fn tools(&self) -> Vec<Value> {
            vec![json!({
                "name": "info",
                "inputSchema": {"type": "object", "properties": {"binary": {"type": "string"}}}
            })]
        }

        fn argv(
            &self,
            tool: &str,
            arguments: &Map<String, Value>,
        ) -> Result<Vec<String>, ArgvError> {
            match tool {
                "info" => Ok(vec![arguments["binary"].as_str().unwrap_or("").into()]),
                _ => Err(ArgvError::UnknownTool(tool.into())),
            }
        }
    }

    /// An unknown tool is -32602 over HTTP as over stdio, even when its
    /// `binary` would be rejected.
    #[test]
    fn an_unknown_tool_is_reported_before_its_binary_is_checked() {
        let root = scratch_dir("unknown");
        let scoped = ScopedTools {
            root: root.clone(),
            inner: OneTool,
        };
        let arguments = json!({"binary": "../etc/passwd"});
        assert_eq!(
            scoped.argv("nope", arguments.as_object().unwrap()),
            Err(ArgvError::UnknownTool("nope".into()))
        );
        assert!(matches!(
            scoped.argv("info", arguments.as_object().unwrap()),
            Err(ArgvError::InvalidArguments(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    /// Serve the real `/mcp` router on an ephemeral loopback port.
    async fn serve_router() -> u16 {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let root = scratch_dir("router");
        let handler = Handler::new(
            Server {
                info: ServerInfo {
                    name: "test",
                    title: "Test",
                    version: "1",
                    instructions: "Test.",
                },
                runner: ScopedTools {
                    root,
                    inner: OneTool,
                },
                child: ChildCommand {
                    program: "/usr/bin/true".into(),
                    display_name: "test".into(),
                    leading_args: Vec::new(),
                    timeout: Duration::from_secs(5),
                    clear_environment: true,
                },
            },
            1,
        )
        .unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let (app, _stop) = router(handler, address, bearer(), Duration::from_secs(5));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        port
    }

    /// One HTTP/1.1 request; the status code and the whole response.
    async fn request(port: u16, method: &str, headers: &[(&str, String)]) -> (u16, String) {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let mut text = format!(
            "{method} /mcp HTTP/1.1\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        text.push_str("\r\n");
        text.push_str(body);
        stream.write_all(text.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let status = response[9..12].parse().unwrap();
        (status, response)
    }

    #[tokio::test]
    async fn the_router_checks_bearer_method_host_and_origin() {
        let port = serve_router().await;
        let host = ("Host", format!("127.0.0.1:{port}"));
        let auth = ("Authorization", format!("Bearer {TOKEN}"));

        let (status, response) = request(port, "POST", &[host.clone(), auth.clone()]).await;
        assert_eq!(status, 200, "{response}");
        assert!(response.contains("\"serverInfo\""), "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{response}"
        );

        let (status, response) = request(port, "POST", std::slice::from_ref(&host)).await;
        assert_eq!(status, 401, "{response}");
        let wrong = (
            "Authorization",
            format!("Bearer {}", TOKEN.replace('f', "e")),
        );
        assert_eq!(request(port, "POST", &[host.clone(), wrong]).await.0, 401);
        assert_eq!(
            request(port, "POST", &[host.clone(), auth.clone(), auth.clone()])
                .await
                .0,
            401
        );
        // Only POST. rmcp's stateless service answers GET, PUT, DELETE and
        // PATCH with the same 405 and `Allow: POST`, so this pins the
        // contract; it cannot tell the middleware's own check from rmcp's.
        let (status, response) = request(port, "GET", &[host.clone(), auth.clone()]).await;
        assert_eq!(status, 405, "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("\r\nallow: post\r\n"),
            "{response}"
        );

        let other_host = ("Host", format!("localhost:{port}"));
        let (status, response) = request(port, "POST", &[other_host, auth.clone()]).await;
        assert_eq!(status, 403, "{response}");
        let origin = ("Origin", format!("http://127.0.0.1:{port}"));
        let (status, response) = request(port, "POST", &[host, auth, origin]).await;
        assert_eq!(status, 403, "{response}");
    }
}

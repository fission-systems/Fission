# Isolated Streamable HTTP for Linux

The `mcp-http` build feature enables a single-tenant, stateless MCP endpoint.
The listener binds IPv4 loopback and serves POST requests at `/mcp`. Deploy a
TLS reverse proxy on the same host to expose that route. Forward the exact
upstream Host header `127.0.0.1:<port>` and the client's Authorization header.
Keep request and response buffering and timeouts bounded at the proxy. Avoid
logging Authorization or tool request bodies. The endpoint rejects browser
Origin headers. GET and DELETE are unavailable because there is no persistent
MCP session.

## Setup

Build the executable and launch it under a dedicated unprivileged service
account. Linux user namespaces must be available, with bubblewrap supporting
`--disable-userns` and `--size` and util-linux `prlimit` installed. The
server checks that it can launch an isolated worker before binding.

```sh
cargo build --locked --release -p fission-cli --features mcp-http
umask 077
openssl rand -hex 32 > /path/to/private/fission-mcp.token

FISSION_MCP_HTTP_PORT=3000 \
FISSION_MCP_HTTP_ROOT=/path/to/dedicated-inputs \
FISSION_MCP_HTTP_TOKEN_FILE=/path/to/private/fission-mcp.token \
target/release/fission_cli mcp
```

Clients send `Authorization: Bearer <token>` on every request. The token file
must be owned by the service account and private to it. Keep it outside the
input directory. Rotate it by replacing the file, restarting the service,
and updating client credentials.

Place only artifacts intended for the entire authenticated tenant in the input
directory. The operator controls the directory, its ancestors, and its contents.
Keep uploads and writable shared trees elsewhere. Tools take a relative
`binary` path. Absolute paths, parent traversal, symlinks, nonregular files,
and files larger than 128 MiB are rejected. The worker sees the dedicated
directory mounted read-only under `/inputs`. Startup CLI options and environment
overrides used by stdio are omitted from HTTP worker commands. HTTP workers
run with database and unpacking disabled.

## Worker and request limits

Each tool call runs in bubblewrap with separate user, mount, PID, IPC, UTS,
and network namespaces. The worker receives a minimal `/dev`, a private
`/proc`, a bounded temporary filesystem, the executable, and the read-only
system library directories needed by its dynamic loader. It starts with a clean
environment and dropped capabilities. `prlimit` caps address space, CPU time,
file size, descriptors, and core dumps. The existing worker supervisor caps
wall time and captured output. HTTP also caps request size and concurrent
requests. The proxy should apply connection and request rate limits.

What the worker does **not** have, so the operator must supply it:

- **No seccomp filter.** The worker can make any system call its namespaces
  allow; a kernel bug reachable from an unprivileged user namespace is in
  scope.
- **No process-count limit.** `prlimit` sets no `RLIMIT_NPROC`: that limit
  counts every process of the service account, not one worker, so a per-call
  value would either break the service or bound nothing. The PID namespace
  hides other processes but does not cap how many a worker creates.
- **No memory or PID cgroup.** `--as` caps each process's address space at
  2 GiB, but a worker that forks is not capped in total, and nothing caps the
  sum across concurrent calls.

Run the service in its own systemd unit or cgroup with `MemoryMax=`,
`TasksMax=` and `CPUQuota=` (or the cgroup v2 equivalents) so these limits
hold for the whole service, especially on a shared host.

When a worker prints no JSON envelope, the tool error quotes the last 2,000
characters of its stdout and stderr, as over stdio. The worker runs with a
clean environment and sees only `/inputs`, the executable and the system
libraries, so that text names no other host path.

The stdio entry point remains available with no HTTP settings. Both modes use
the same tool definitions and JSON contract.

Run the local integration smoke using an ELF from the repository:

```sh
python3 scripts/test/mcp_http_smoke.py target/release/fission_cli \
  crates/fission-dir/testdata/ground_truth_fixture.elf
```

The HTTP mode supplies tenant-level Bearer authentication with one credential
and one artifact root per instance. Run separate instances for tenants with
different access requirements.

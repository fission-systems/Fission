//! The isolation boundary generated and reconstructed programs run inside.
//!
//! A Csmith program and its reconstruction are untrusted native code: the
//! reconstruction is whatever the decompiler printed, recompiled, and a
//! wrong store can write anywhere it can reach. They never run directly on
//! the host. The only backend is bubblewrap on Linux:
//!
//! - new user, PID, network, IPC, UTS and cgroup namespaces
//!   (`--unshare-all`): no network but a down loopback, no other processes;
//! - a read-only `/usr` (the C runtime) and nothing else of the host's file
//!   system: no home directory, no checkout, no case directory; the program
//!   itself is bound read-only at `/case/prog`, and `/tmp` is a small tmpfs;
//! - an empty environment;
//! - `prlimit` resource limits on the program: address space, CPU seconds,
//!   file size, open files, no core dumps;
//! - the harness's wall-clock deadline, after which the sandbox's process
//!   group is killed; `--die-with-parent` and the PID namespace take every
//!   process inside with it.
//!
//! On any other host (macOS included) the harness refuses to execute; see
//! `docs/adr/0026-csmith-semantic-fuzzing-is-an-external-harness.md`.

use super::process::{self, Output, Status};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Resource limits for one sandboxed execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub wall: Duration,
    pub cpu_seconds: u64,
    pub address_space_mb: u64,
    pub file_size_mb: u64,
    pub tmpfs_mb: u64,
    pub output_cap: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            wall: Duration::from_secs(10),
            cpu_seconds: 8,
            address_space_mb: 512,
            file_size_mb: 16,
            tmpfs_mb: 16,
            output_cap: 1 << 20,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Sandbox {
    bwrap: PathBuf,
    prlimit: PathBuf,
    pub limits: Limits,
}

impl Sandbox {
    /// Finds bubblewrap and prlimit and proves the boundary works: a probe
    /// runs inside it and must see no network interface but `lo` and no
    /// process but itself and the sandbox's init.
    pub fn new(limits: Limits) -> Result<Sandbox, String> {
        if !cfg!(target_os = "linux") {
            return Err(
                "no isolation backend on this host: the harness executes generated programs only \
                 inside bubblewrap on Linux (run it in a Linux VM or on a Linux runner)"
                    .to_string(),
            );
        }
        let bwrap = super::tools::which("bwrap")
            .ok_or("bubblewrap (`bwrap`) is not installed; it is the isolation boundary")?;
        let prlimit = super::tools::which("prlimit")
            .ok_or("`prlimit` (util-linux) is not installed; it sets the resource limits")?;
        let sandbox = Sandbox {
            bwrap,
            prlimit,
            limits,
        };
        sandbox.probe()?;
        Ok(sandbox)
    }

    pub fn bwrap_path(&self) -> &Path {
        &self.bwrap
    }

    /// The `bwrap` argument vector that runs `program` (an absolute path on
    /// the host) as `/case/prog` under the limits.
    pub fn arguments(&self, program: &Path, inner: &[&str]) -> Vec<String> {
        let limits = &self.limits;
        let mut args: Vec<String> = [
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.push((limits.tmpfs_mb * 1024 * 1024).to_string());
        args.extend(["--tmpfs", "/tmp", "--chdir", "/tmp"].map(String::from));
        args.extend([
            "--ro-bind".to_string(),
            program.display().to_string(),
            "/case/prog".to_string(),
        ]);
        args.push("--".to_string());
        args.push(self.prlimit.display().to_string());
        args.push(format!("--as={}", limits.address_space_mb * 1024 * 1024));
        args.push(format!("--cpu={}", limits.cpu_seconds));
        args.push(format!("--fsize={}", limits.file_size_mb * 1024 * 1024));
        args.push("--nofile=64".to_string());
        args.push("--core=0".to_string());
        args.push("--".to_string());
        if inner.is_empty() {
            args.push("/case/prog".to_string());
        } else {
            args.extend(inner.iter().map(|s| s.to_string()));
        }
        args
    }

    /// Runs `program` inside the sandbox. bubblewrap reports a program
    /// killed by signal N as exit status 128 + N; that is turned back into
    /// the signal (a program that calls `exit(139)` reads as signal 11).
    pub fn execute(&self, program: &Path, scratch: &Path) -> Output {
        self.run(program, &[], scratch)
    }

    fn run(&self, program: &Path, inner: &[&str], scratch: &Path) -> Output {
        let args = self.arguments(program, inner);
        let mut output = process::run(
            &self.bwrap,
            &args,
            scratch,
            self.limits.wall,
            self.limits.output_cap,
        );
        if let Some(reason) = launcher_failure(&output) {
            output.status = Status::SpawnFailed(reason);
        } else if let Status::Exit(code @ 129..=159) = output.status {
            output.status = Status::Signal(code - 128);
        }
        output
    }

    fn probe(&self) -> Result<(), String> {
        // `cat` stands in for the program: it is bound from /usr, which the
        // sandbox exposes read-only anyway.
        let cat = Path::new("/usr/bin/cat");
        let args = self.arguments(cat, &["/usr/bin/cat", "/proc/net/dev", "/proc/self/status"]);
        let out = process::run(
            &self.bwrap,
            &args,
            Path::new("/"),
            Duration::from_secs(20),
            1 << 16,
        );
        if !out.status.success() {
            return Err(format!(
                "the bubblewrap sandbox does not start here ({}): {}",
                out.status.describe(),
                out.stderr_text().trim()
            ));
        }
        let text = out.stdout_text();
        // /proc/self/status follows /proc/net/dev; it starts with `Name:`.
        let net_dev = text.split("\nName:").next().unwrap_or("");
        let interfaces = network_interfaces(net_dev);
        if interfaces.iter().any(|name| name != "lo") {
            return Err(format!(
                "the sandbox can see network interfaces {interfaces:?}; refusing to execute"
            ));
        }
        // A fresh PID namespace: the probe runs as a low PID.
        let pid = text
            .lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse::<u32>().ok());
        match pid {
            Some(pid) if pid < 16 => Ok(()),
            other => Err(format!(
                "the sandbox is not in its own PID namespace (probe PID {other:?}); refusing to execute"
            )),
        }
    }
}

/// bubblewrap and prlimit report their own failures (a namespace or tmpfs
/// that cannot be set up, a program that cannot be executed) on stderr as
/// `bwrap: ...` or `prlimit: ...` with a nonzero exit. The program never ran,
/// so that is an infrastructure failure, not the program's behavior.
/// Generated programs write nothing to stderr.
fn launcher_failure(output: &Output) -> Option<String> {
    if output.status.success() {
        return None;
    }
    let text = output.stderr_text();
    let line = text.lines().find(|line| !line.trim().is_empty())?.trim();
    (line.starts_with("bwrap:") || line.starts_with("prlimit:")).then(|| format!("sandbox: {line}"))
}

/// Interface names from `/proc/net/dev` (two header lines, then `name: ...`).
fn network_interfaces(proc_net_dev: &str) -> Vec<String> {
    proc_net_dev
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            // Header lines have `|` columns, not counters after the colon.
            (!name.contains('|') && rest.trim_start().starts_with(|c: char| c.is_ascii_digit()))
                .then(|| name.trim().to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interfaces_are_read_from_proc_net_dev() {
        let text = "Inter-|   Receive                                                |  Transmit\n \
                    face |bytes    packets errs drop fifo frame compressed multicast|bytes\n    \
                    lo:       0       0    0    0    0     0          0         0        0\n  \
                    eth0: 1234 5 0 0 0 0 0 0 99\n";
        assert_eq!(network_interfaces(text), vec!["lo", "eth0"]);
    }

    fn output(status: Status, stderr: &str) -> Output {
        Output {
            status,
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
            truncated: false,
            elapsed: Duration::ZERO,
        }
    }

    #[test]
    fn a_launcher_failure_is_not_the_program_s_behavior() {
        let failed = output(
            Status::Exit(1),
            "bwrap: Creating new namespace failed: No space left on device\n",
        );
        assert_eq!(
            launcher_failure(&failed).as_deref(),
            Some("sandbox: bwrap: Creating new namespace failed: No space left on device")
        );
        let exec = output(
            Status::Exit(126),
            "prlimit: failed to execute /case/prog: Permission denied\n",
        );
        assert!(launcher_failure(&exec).is_some());
        // The program's own nonzero exit, with or without stderr, is behavior.
        assert_eq!(launcher_failure(&output(Status::Exit(1), "")), None);
        assert_eq!(launcher_failure(&output(Status::Exit(127), "oops\n")), None);
        assert_eq!(launcher_failure(&output(Status::Signal(11), "")), None);
        assert_eq!(
            launcher_failure(&output(Status::Exit(0), "bwrap: warning\n")),
            None
        );
    }

    #[test]
    fn the_program_is_bound_read_only_and_limited() {
        let sandbox = Sandbox {
            bwrap: PathBuf::from("/usr/bin/bwrap"),
            prlimit: PathBuf::from("/usr/bin/prlimit"),
            limits: Limits::default(),
        };
        let args = sandbox.arguments(Path::new("/work/case/orig.bin"), &[]);
        let joined = args.join(" ");
        assert!(joined.starts_with("--unshare-all --die-with-parent"));
        assert!(joined.contains("--ro-bind /work/case/orig.bin /case/prog"));
        assert!(joined.contains("--clearenv"));
        assert!(joined.contains(&format!("--as={}", 512 * 1024 * 1024)));
        assert!(joined.ends_with("--core=0 -- /case/prog"));
        // Nothing of the host but /usr is bound.
        let binds: Vec<&String> = args
            .iter()
            .zip(args.iter().skip(1))
            .filter(|(flag, _)| flag.as_str() == "--ro-bind" || flag.as_str() == "--bind")
            .map(|(_, source)| source)
            .collect();
        assert_eq!(binds, ["/usr", "/work/case/orig.bin"]);
    }

    /// Runs only where bubblewrap works (the harness's own host); elsewhere
    /// the constructor's refusal is the behavior under test.
    #[test]
    #[ignore = "needs bubblewrap and unprivileged user namespaces"]
    fn the_sandbox_has_no_network_and_its_own_pid_namespace() {
        Sandbox::new(Limits::default()).expect("sandbox probe");
    }

    /// The claims the probe does not check: nothing of the host but `/usr`
    /// is visible and nothing of it is writable, the resource limits bite,
    /// and the wall-clock kill takes every process inside with it.
    #[test]
    #[ignore = "needs bubblewrap and unprivileged user namespaces"]
    fn the_sandbox_hides_the_host_enforces_its_limits_and_leaves_nothing_running() {
        let sandbox = Sandbox::new(Limits {
            wall: Duration::from_secs(2),
            cpu_seconds: 30,
            address_space_mb: 64,
            file_size_mb: 1,
            tmpfs_mb: 16,
            output_cap: 1 << 16,
        })
        .expect("sandbox probe");
        let sh = |script: &str| {
            sandbox.run(
                Path::new("/usr/bin/sh"),
                &["/usr/bin/sh", "-c", script],
                Path::new("/"),
            )
        };

        // The host: no /etc, no home, no checkout; /usr and the program are
        // read-only.
        let checkout = env!("CARGO_MANIFEST_DIR");
        let out = sh(&format!(
            "for p in /etc/hostname /home /root '{checkout}'; do test -e \"$p\" && echo \"seen $p\"; done; \
             for p in /usr/x /case/prog; do (echo x >> \"$p\") 2>/dev/null && echo \"wrote $p\"; done; \
             echo done"
        ));
        assert_eq!(out.status, Status::Exit(0), "{}", out.stderr_text());
        assert_eq!(out.stdout_text(), "done\n");

        // File size: a write past the limit is killed by SIGXFSZ (25).
        let out = sh("head -c 2000000 /dev/zero > /tmp/f; echo $?");
        assert_eq!(out.stdout_text(), "153\n");

        // Address space: 100 MB does not fit in 64.
        let out = sh("x=$(head -c 100000000 /dev/zero | tr '\\0' a); echo ${#x}");
        assert!(
            !out.stdout_text().contains("100000000"),
            "{:?} {}",
            out.status,
            out.stdout_text()
        );

        // Wall clock: a busy loop with a long-lived sibling is killed, the
        // pipes close, and no process of it is left on the host.
        let marker = "987654321";
        let start = std::time::Instant::now();
        let out = sh(&format!("/usr/bin/sleep {marker} & while :; do :; done"));
        assert_eq!(out.status, Status::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "{:?}",
            start.elapsed()
        );
        std::thread::sleep(Duration::from_millis(500));
        let survivors: Vec<String> = std::fs::read_dir("/proc")
            .expect("/proc")
            .flatten()
            .filter_map(|entry| std::fs::read(entry.path().join("cmdline")).ok())
            .map(|cmdline| String::from_utf8_lossy(&cmdline).replace('\0', " "))
            .filter(|cmdline| cmdline.contains(marker))
            .collect();
        assert!(survivors.is_empty(), "left running: {survivors:?}");
    }
}

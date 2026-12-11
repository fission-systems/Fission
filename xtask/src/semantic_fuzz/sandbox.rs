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
        let args = self.arguments(program, &[]);
        let mut output = process::run(
            &self.bwrap,
            &args,
            scratch,
            self.limits.wall,
            self.limits.output_cap,
        );
        if let Status::Exit(code @ 129..=159) = output.status {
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
}

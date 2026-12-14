//! Running a command with a wall-clock deadline and capped output.
//!
//! Every command the harness starts goes through [`run`]: the trusted tools
//! (Csmith, the C compilers, binutils, `fission_cli`) directly, the generated
//! and reconstructed programs inside the sandbox (`sandbox`). The child gets
//! its own process group, so a timeout kills the whole tree a compiler driver
//! started, not only the driver.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// How a command ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Exited with this code.
    Exit(i32),
    /// Killed by this signal (Unix).
    Signal(i32),
    /// Still running at the deadline; the process group was killed.
    TimedOut,
    /// Could not be started (the message says why).
    SpawnFailed(String),
}

impl Status {
    pub fn success(&self) -> bool {
        *self == Status::Exit(0)
    }

    /// Stable text for reports: `exit:0`, `signal:11`, `timeout`, `spawn-failed`.
    pub fn describe(&self) -> String {
        match self {
            Status::Exit(code) => format!("exit:{code}"),
            Status::Signal(signal) => format!("signal:{signal}"),
            Status::TimedOut => "timeout".to_string(),
            Status::SpawnFailed(_) => "spawn-failed".to_string(),
        }
    }
}

/// A finished command.
#[derive(Clone, Debug)]
pub struct Output {
    pub status: Status,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Bytes the child wrote beyond the cap, which were read and dropped.
    pub truncated: bool,
    pub elapsed: Duration,
}

impl Output {
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

/// Runs `program args` in `dir` and waits at most `timeout`. stdout and
/// stderr are each kept up to `cap` bytes; the rest is drained so the child
/// never blocks on a full pipe.
pub fn run(program: &Path, args: &[String], dir: &Path, timeout: Duration, cap: usize) -> Output {
    let start = Instant::now();
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return Output {
                status: Status::SpawnFailed(format!("{}: {error}", program.display())),
                stdout: Vec::new(),
                stderr: Vec::new(),
                truncated: false,
                elapsed: start.elapsed(),
            };
        }
    };
    let stdout = child.stdout.take().map(|pipe| drain(pipe, cap));
    let stderr = child.stderr.take().map(|pipe| drain(pipe, cap));
    let deadline = start + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break exit_status(status),
            Ok(None) if Instant::now() >= deadline => {
                kill_group(child.id());
                let _ = child.kill();
                let _ = child.wait();
                break Status::TimedOut;
            }
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(error) => break Status::SpawnFailed(format!("wait: {error}")),
        }
    };
    // The pipes close when the last process holding them exits. A process
    // that escaped the group kill would hold them open forever, so the wait
    // for the rest of the output is bounded; output cut short that way is
    // reported as truncated, which is never a match.
    let grace_end = Instant::now() + PIPE_GRACE;
    let collect = |pipe: Option<mpsc::Receiver<(Vec<u8>, bool)>>| {
        pipe.map(|rx| {
            rx.recv_timeout(grace_end.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|_| (Vec::new(), true))
        })
        .unwrap_or_default()
    };
    let (stdout, out_truncated) = collect(stdout);
    let (stderr, err_truncated) = collect(stderr);
    Output {
        status,
        stdout,
        stderr,
        truncated: out_truncated || err_truncated,
        elapsed: start.elapsed(),
    }
}

/// How long the output may take to arrive after the command ended.
const PIPE_GRACE: Duration = Duration::from_secs(5);

fn drain<R: Read + Send + 'static>(mut pipe: R, cap: usize) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut buffer = [0u8; 8192];
        loop {
            match pipe.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let room = cap.saturating_sub(kept.len());
                    kept.extend_from_slice(&buffer[..read.min(room)]);
                    truncated |= read > room;
                }
            }
        }
        let _ = tx.send((kept, truncated));
    });
    rx
}

#[cfg(unix)]
fn exit_status(status: std::process::ExitStatus) -> Status {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => Status::Exit(code),
        (None, Some(signal)) => Status::Signal(signal),
        (None, None) => Status::SpawnFailed("no exit code or signal".to_string()),
    }
}

#[cfg(not(unix))]
fn exit_status(status: std::process::ExitStatus) -> Status {
    Status::Exit(status.code().unwrap_or(-1))
}

/// Kills the process group the child leads (it was started with
/// `process_group(0)`). std has no `killpg`, so `kill(1)` does it.
fn kill_group(pid: u32) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    let _ = pid;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str, timeout_ms: u64, cap: usize) -> Output {
        run(
            Path::new("/bin/sh"),
            &["-c".to_string(), script.to_string()],
            Path::new("/"),
            Duration::from_millis(timeout_ms),
            cap,
        )
    }

    #[test]
    fn exit_code_and_output_are_kept() {
        let out = sh("echo hi; echo err >&2; exit 3", 5_000, 1024);
        assert_eq!(out.status, Status::Exit(3));
        assert_eq!(out.stdout, b"hi\n");
        assert_eq!(out.stderr, b"err\n");
        assert!(!out.truncated);
    }

    #[test]
    fn a_child_past_its_deadline_is_killed_with_its_children() {
        // The grandchild would keep the pipe open for 30 s if only the shell died.
        let start = Instant::now();
        let out = sh("sleep 30 & sleep 30", 200, 1024);
        assert_eq!(out.status, Status::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn a_pipe_held_open_after_the_command_ends_does_not_block() {
        // The background sleep keeps stdout open long after the shell exits.
        let start = Instant::now();
        // A non-interactive shell exits while its background child still owns
        // the stdout pipe. This POSIX form works on macOS and Linux (unlike
        // `setsid`, which is not installed on stock macOS).
        let out = sh("echo hi; sleep 8 & exit 0", 5_000, 1024);
        assert_eq!(out.status, Status::Exit(0));
        assert!(out.truncated);
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn output_beyond_the_cap_is_dropped_and_reported() {
        let out = sh("head -c 100000 /dev/zero", 5_000, 1000);
        assert_eq!(out.stdout.len(), 1000);
        assert!(out.truncated);
        assert!(out.status.success());
    }

    #[test]
    fn a_signal_is_not_an_exit_code() {
        let out = sh("kill -SEGV $$", 5_000, 1024);
        assert_eq!(out.status, Status::Signal(11));
    }
}

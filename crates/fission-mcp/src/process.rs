//! Bounded child-process supervision with pipe draining and process-tree termination.

use crate::{CHILD_POLL_INTERVAL, MAX_CHILD_OUTPUT_BYTES};
use std::io::{self, Read};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const INITIAL_PIPE_CAPACITY: usize = 8 * 1024;
const EXIT_REAP_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Result of running a supervised child process.
#[derive(Debug)]
pub(crate) enum ChildOutcome {
    Exited(Output),
    TimedOut,
    Cancelled,
    OutputLimitExceeded { stream: &'static str, limit: usize },
}

pub(crate) enum ReadError {
    Io(io::Error),
    TooLarge { limit: usize },
}

struct PipeSignal {
    finished_readers: Mutex<usize>,
    changed: Condvar,
}

impl PipeSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            finished_readers: Mutex::new(0),
            changed: Condvar::new(),
        })
    }

    fn mark_finished(&self) {
        let mut count = self
            .finished_readers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *count += 1;
        self.changed.notify_one();
    }
}

struct FinishOnDrop(Arc<PipeSignal>);

impl Drop for FinishOnDrop {
    fn drop(&mut self) {
        self.0.mark_finished();
    }
}

pub(crate) fn read_output(pipe: impl Read, limit: usize) -> Result<Vec<u8>, ReadError> {
    let mut bytes = Vec::with_capacity(INITIAL_PIPE_CAPACITY.min(limit));
    pipe.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(ReadError::Io)?;
    if bytes.len() > limit {
        return Err(ReadError::TooLarge { limit });
    }
    Ok(bytes)
}

fn spawn_reader(
    pipe: impl Read + Send + 'static,
    limit: usize,
    signal: Arc<PipeSignal>,
) -> JoinHandle<Result<Vec<u8>, ReadError>> {
    thread::spawn(move || {
        let _notify = FinishOnDrop(signal);
        read_output(pipe, limit)
    })
}

/// Take a reader's result once it has finished; leave it running otherwise.
fn collect_ready(
    stream: &'static str,
    reader: &mut Option<JoinHandle<Result<Vec<u8>, ReadError>>>,
    bytes: &mut Vec<u8>,
) -> Result<(), ChildOutcomeOrIo> {
    if reader.as_ref().is_some_and(JoinHandle::is_finished) {
        match reader
            .take()
            .expect("finished reader exists")
            .join()
            .map_err(|_| ChildOutcomeOrIo::Io(io::Error::other("tool output reader failed")))?
        {
            Ok(data) => *bytes = data,
            Err(ReadError::TooLarge { limit }) => {
                return Err(ChildOutcomeOrIo::Outcome(
                    ChildOutcome::OutputLimitExceeded { stream, limit },
                ));
            }
            Err(ReadError::Io(err)) => return Err(ChildOutcomeOrIo::Io(err)),
        }
    }
    Ok(())
}

enum ChildOutcomeOrIo {
    Outcome(ChildOutcome),
    Io(io::Error),
}

/// Run `command` with its output captured; `None` when it outlives `timeout`,
/// in which case it and every process it started are killed (process group on
/// Unix, Job Object on Windows).
pub fn output_with_timeout(command: &mut Command, timeout: Duration) -> io::Result<Option<Output>> {
    match output_until_with_limit(command, timeout, MAX_CHILD_OUTPUT_BYTES, &|| false)? {
        ChildOutcome::Exited(output) => Ok(Some(output)),
        ChildOutcome::TimedOut | ChildOutcome::Cancelled => Ok(None),
        ChildOutcome::OutputLimitExceeded { .. } => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tool output exceeds the size limit",
        )),
    }
}

/// [`output_with_timeout`] that also stops the child once `cancelled` holds.
/// Each stream is capped at `output_limit` bytes.
pub(crate) fn output_until_with_limit(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
    cancelled: &impl Fn() -> bool,
) -> io::Result<ChildOutcome> {
    let started = Instant::now();
    if cancelled() {
        return Ok(ChildOutcome::Cancelled);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Its own process group, so a timeout can stop whatever the child started
    // too: a grandchild left running keeps the output pipes open.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(command, 0);
    let mut child = command.spawn()?;
    // Windows: put the child in a kill-on-close Job Object so grandchildren
    // die with it. Assigned after spawn: a grandchild created before
    // AssignProcessToJobObject can escape the job (same gap as the decompiler
    // worker; `std::process` cannot assign at create). Failure falls back to
    // killing only the direct child.
    #[cfg(windows)]
    let job = job::Job::contain(&child).ok();
    // Both pipes are drained while the child runs: either could fill up and
    // block it. Readers signal `PipeSignal` on EOF or error so fast children
    // wake immediately without sleeping the full poll interval.
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let signal = PipeSignal::new();
    let mut stdout_reader = Some(spawn_reader(stdout, output_limit, Arc::clone(&signal)));
    let mut stderr_reader = Some(spawn_reader(stderr, output_limit, Arc::clone(&signal)));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = loop {
        if let Err(err) = collect_ready("stdout", &mut stdout_reader, &mut stdout)
            .and_then(|()| collect_ready("stderr", &mut stderr_reader, &mut stderr))
        {
            break Err(err);
        }
        // A descendant can still own the pipes after the direct child exits.
        // Reap only once both readers finish, so the deadline still applies
        // and the process-group id cannot be reused before the kill.
        let both_closed = stdout_reader.is_none() && stderr_reader.is_none();
        if both_closed {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {}
                Err(error) => break Err(ChildOutcomeOrIo::Io(error)),
            }
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if cancelled() {
            break Err(ChildOutcomeOrIo::Outcome(ChildOutcome::Cancelled));
        }
        if remaining.is_zero() {
            break Err(ChildOutcomeOrIo::Outcome(ChildOutcome::TimedOut));
        }
        if both_closed {
            thread::sleep(remaining.min(EXIT_REAP_POLL_INTERVAL));
        } else {
            let collected =
                usize::from(stdout_reader.is_none()) + usize::from(stderr_reader.is_none());
            let guard = signal
                .finished_readers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *guard == collected {
                let _ = signal
                    .changed
                    .wait_timeout(guard, remaining.min(CHILD_POLL_INTERVAL));
            }
        }
    };
    match result {
        Ok(status) => Ok(ChildOutcome::Exited(Output {
            status,
            stdout,
            stderr,
        })),
        Err(err) => {
            #[cfg(windows)]
            kill_tree(&mut child, job.as_ref());
            #[cfg(not(windows))]
            kill_tree(&mut child);
            // Reap the direct child; it may also have exited on its own between
            // try_wait and the kill. Readers still running are not joined: a pipe
            // some process still holds cannot hold the call.
            child.wait()?;
            match err {
                ChildOutcomeOrIo::Outcome(outcome) => Ok(outcome),
                ChildOutcomeOrIo::Io(io_err) => Err(io_err),
            }
        }
    }
}

/// Stop the child and every process in its group / Job Object.
///
/// Private on purpose: on Unix it signals the child's process-group id, which
/// is only the child's own group while the child is not yet reaped. After
/// `wait` or a successful `try_wait` the pid may belong to an unrelated
/// process, so the only caller, [`output_until_with_limit`], calls it before
/// it reaps. One function (not split by `cfg`) so wasm32-wasip1 and other
/// non-Unix / non-Windows targets still compile: those cfgs are empty and
/// only `child.kill()` runs.
fn kill_tree(child: &mut std::process::Child, #[cfg(windows)] job: Option<&job::Job>) {
    #[cfg(unix)]
    if let Ok(group) = libc::pid_t::try_from(child.id()) {
        // SAFETY: killpg only sends a signal; the group is the one the child
        // was spawned into (process_group(0) in output_until_with_limit), so it
        // holds no unrelated process.
        unsafe {
            libc::killpg(group, libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    if let Some(job) = job {
        job.terminate();
    }
    let _ = child.kill();
}

/// Windows Job Object: every process the tool child creates joins the job
/// (no breakaway is granted), so TerminateJobObject — or closing the last
/// handle via KILL_ON_JOB_CLOSE — ends the whole tree.
#[cfg(windows)]
mod job {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };

    pub(super) struct Job(HANDLE);

    impl Job {
        pub(super) fn contain(child: &Child) -> io::Result<Self> {
            // SAFETY: null attributes/name create an anonymous job.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = Self(handle);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` is a valid JOBOBJECT_EXTENDED_LIMIT_INFORMATION
            // of the size passed, for the matching information class.
            let ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: both handles are valid and owned for this call.
            let ok = unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }

        pub(super) fn terminate(&self) {
            // SAFETY: valid job handle owned by `self`.
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: closing the handle we created; KILL_ON_JOB_CLOSE
            // ends any process still in the job.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

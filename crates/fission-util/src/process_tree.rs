//! A child process that can be ended together with everything it started.

use std::io;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

/// A child in a process group of its own (Unix) or a Job Object (Windows).
///
/// Only [`ProcessTree::kill`] ends the tree. Dropping it leaves the processes
/// alone, and so does the end of this process: a child that notices its closed
/// input can still finish what it is doing.
///
/// A descendant that leaves the group (`setsid`), or that a Windows child
/// starts before it is in the job, is not reached. On other systems only the
/// child itself is.
pub struct ProcessTree {
    child: Child,
    /// The child's exit was collected, so its id may belong to another process.
    reaped: bool,
    #[cfg(windows)]
    job: Option<crate::job::Job>,
}

impl ProcessTree {
    /// Start `command`. Ctrl+C at the terminal does not reach it.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            command.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            command.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }
        let child = command.spawn()?;
        Ok(Self {
            // Without a job, `kill` still ends the child.
            #[cfg(windows)]
            job: crate::job::Job::track(&child).ok(),
            child,
            reaped: false,
        })
    }

    /// The piped streams, each only the first time.
    pub fn take_pipes(&mut self) -> (Option<ChildStdin>, Option<ChildStdout>, Option<ChildStderr>) {
        (
            self.child.stdin.take(),
            self.child.stdout.take(),
            self.child.stderr.take(),
        )
    }

    /// Whether the child ended by itself. Once it has, [`ProcessTree::kill`]
    /// does nothing: what the child left running is no longer reached.
    pub fn has_exited(&mut self) -> bool {
        self.reaped |= matches!(self.child.try_wait(), Ok(Some(_)));
        self.reaped
    }

    /// End the child and everything it started, and collect the child's exit.
    pub fn kill(&mut self) {
        if self.reaped {
            return;
        }
        #[cfg(unix)]
        if let Ok(group) = libc::pid_t::try_from(self.child.id()) {
            // SAFETY: `killpg` only sends a signal. The child leads this group
            // (`spawn`) and has not been waited for, so the id is still its.
            unsafe {
                libc::killpg(group, libc::SIGKILL);
            }
        }
        #[cfg(windows)]
        if let Some(job) = &self.job {
            job.terminate();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
    }
}

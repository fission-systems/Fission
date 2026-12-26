//! Windows Job Object helper for killing a child process tree together.

use std::io;
use std::os::windows::io::AsRawHandle;
use std::process::Child;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};

/// Anonymous Windows Job Object.
///
/// Every process the assigned child creates joins the job (no breakaway is
/// granted), so [`Job::terminate`] ends the whole tree. For a job from
/// [`Job::contain`], closing the last handle on drop does too.
///
/// Assignment happens after `spawn`, because `std::process::Command` cannot
/// assign a child at creation time. A grandchild started before
/// `AssignProcessToJobObject` can therefore escape the job.
pub struct Job(HANDLE);

// SAFETY: a job handle belongs to the process, not to a thread, and `Job` is
// its only owner.
unsafe impl Send for Job {}

impl Job {
    fn new() -> io::Result<Self> {
        // SAFETY: null attributes/name create an anonymous job.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    /// Create an anonymous job and assign `child` to it. Only
    /// [`Job::terminate`] ends it: when this process goes away, the child
    /// lives on.
    pub fn track(child: &Child) -> io::Result<Self> {
        let job = Self::new()?;
        job.assign(child)?;
        Ok(job)
    }

    /// Create an anonymous kill-on-close job and assign `child` to it.
    pub fn contain(child: &Child) -> io::Result<Self> {
        let job = Self::new()?;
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
        job.assign(child)?;
        Ok(job)
    }

    fn assign(&self, child: &Child) -> io::Result<()> {
        // SAFETY: both handles are valid and owned for this call.
        let ok = unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Terminate every process currently in the job with exit code `1`.
    pub fn terminate(&self) {
        // SAFETY: valid job handle owned by `self`.
        unsafe {
            TerminateJobObject(self.0, 1);
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: closing the handle we created; with KILL_ON_JOB_CLOSE this
        // ends any process still in the job.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

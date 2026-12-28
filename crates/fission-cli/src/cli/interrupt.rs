//! Ctrl+C handling without an external crate.
//!
//! [`set_flag_on_interrupt`] makes Ctrl+C (SIGINT on Unix; CTRL_C_EVENT and
//! CTRL_BREAK_EVENT on Windows) set a `'static` [`AtomicBool`] instead of
//! terminating the process. The handler does nothing but an atomic store,
//! which is async-signal-safe, so no helper thread or self-pipe is needed.
//!
//! On Unix the handler is installed with `SA_RESTART`, so a system call the
//! signal interrupts is restarted rather than failing with `EINTR`.
//! Installing again replaces the flag; only one flag is active at a time.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

static FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

// A wasm module has no signals to install a handler for.
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn raise_flag() {
    let flag = FLAG.load(Ordering::SeqCst);
    if !flag.is_null() {
        // SAFETY: only `'static` references are ever stored in FLAG.
        unsafe { (*flag).store(true, Ordering::Relaxed) };
    }
}

/// Route Ctrl+C to `flag` (set to `true`) for the rest of the process.
pub fn set_flag_on_interrupt(flag: &'static AtomicBool) -> io::Result<()> {
    FLAG.store(
        flag as *const AtomicBool as *mut AtomicBool,
        Ordering::SeqCst,
    );
    install()
}

/// Route SIGTERM to the flag given to [`set_flag_on_interrupt`] as well, and
/// SIGHUP unless the process ignores it, as under `nohup`. Does nothing off
/// Unix.
pub fn also_flag_on_terminate() -> io::Result<()> {
    #[cfg(unix)]
    {
        handle(libc::SIGTERM)?;
        if !ignored(libc::SIGHUP) {
            handle(libc::SIGHUP)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn ignored(signal: libc::c_int) -> bool {
    // SAFETY: a zeroed sigaction is a valid value to be written over.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: the new-action pointer is null, so this only reads the current
    // action into `current`.
    let read = unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) };
    read == 0 && current.sa_sigaction == libc::SIG_IGN
}

#[cfg(unix)]
fn install() -> io::Result<()> {
    handle(libc::SIGINT)
}

#[cfg(unix)]
fn handle(signal: libc::c_int) -> io::Result<()> {
    extern "C" fn on_signal(_signal: libc::c_int) {
        raise_flag();
    }
    // SAFETY: a zeroed sigaction is a valid starting value; every field the
    // kernel reads is set below.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn install() -> io::Result<()> {
    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    unsafe extern "system" fn on_ctrl(event: u32) -> i32 {
        match event {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                raise_flag();
                1
            }
            _ => 0,
        }
    }

    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if INSTALLED.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    // SAFETY: `on_ctrl` has the PHANDLER_ROUTINE signature and lives forever.
    if unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) } == 0 {
        INSTALLED.store(false, Ordering::SeqCst);
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn install() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Ctrl+C handling is not supported on this platform",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    // One test: the handler and FLAG are process-wide, so two tests running
    // on parallel threads would race on which flag is installed.
    #[test]
    fn sigint_sets_the_flag_with_sa_restart_and_does_not_terminate() {
        static FLAG_UNDER_TEST: AtomicBool = AtomicBool::new(false);
        set_flag_on_interrupt(&FLAG_UNDER_TEST).expect("install handler");

        // SAFETY: `libc::sigaction` is plain C data (an integer flags field, a handler address and
        // a signal mask), so the all-zero bit pattern is a valid value.
        let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(
            // SAFETY: A query only: the new-action pointer is null, so the call changes nothing and
            // writes the current action into `current`, a live local of the right type.
            unsafe { libc::sigaction(libc::SIGINT, std::ptr::null(), &mut current) },
            0
        );
        assert_ne!(current.sa_flags & libc::SA_RESTART, 0);
        assert_ne!(current.sa_sigaction, libc::SIG_DFL);

        assert!(!FLAG_UNDER_TEST.load(Ordering::SeqCst));
        // raise() delivers the signal to this thread before it returns.
        // SAFETY: The handler installed above only stores to an `AtomicBool`, so raising SIGINT
        // neither terminates the process nor runs anything that is unsafe in a signal handler.
        // `raise` delivers the signal to this thread before it returns.
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        assert!(FLAG_UNDER_TEST.load(Ordering::SeqCst));
        // A second Ctrl+C is handled the same way: the process is still here.
        FLAG_UNDER_TEST.store(false, Ordering::SeqCst);
        // SAFETY: As above: the handler is still installed, so the signal is handled and the
        // process lives on.
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        assert!(FLAG_UNDER_TEST.load(Ordering::SeqCst));
        // SIGTERM, once asked for, sets it too.
        also_flag_on_terminate().expect("install handler");
        FLAG_UNDER_TEST.store(false, Ordering::SeqCst);
        // SAFETY: As above, with the same handler installed for SIGTERM.
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        assert!(FLAG_UNDER_TEST.load(Ordering::SeqCst));

        // A closed terminal is an interrupt too, unless the process was told to
        // outlive it (`nohup`).
        let hangup = || {
            // SAFETY: as for SIGINT above, a query into a zeroed local.
            let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: the new-action pointer is null, so nothing changes.
            let read = unsafe { libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut current) };
            assert_eq!(read, 0);
            current.sa_sigaction
        };
        // SAFETY: ignoring a signal installs no code.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        also_flag_on_terminate().expect("install handler");
        assert_eq!(hangup(), libc::SIG_IGN);
        // SAFETY: the default action is restored before the handler is asked for.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_DFL) };
        also_flag_on_terminate().expect("install handler");
        assert_ne!(hangup(), libc::SIG_DFL);
        FLAG_UNDER_TEST.store(false, Ordering::SeqCst);
        // SAFETY: the handler installed just above only stores to an atomic.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        assert!(FLAG_UNDER_TEST.load(Ordering::SeqCst));
    }
}

//! Opening a native plugin library and looking up its symbols.
//!
//! Unix: `dlopen(path, RTLD_LAZY | RTLD_LOCAL)` / `dlsym` / `dlclose`.
//! Windows: `LoadLibraryExW` / `GetProcAddress` / `FreeLibrary` with
//! critical-error dialogs suppressed for the load.
//!
//! An error displays as `<call> failed` (for example `dlopen failed`), the
//! text plugin-load messages have always carried; the OS detail (the
//! `dlerror()` text or the Windows error) is kept for `Debug`.

use std::ffi::c_void;
use std::fmt;
use std::path::Path;
use std::ptr::NonNull;

/// Why a library could not be opened or a symbol not found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DylibError {
    /// The loader call that failed, e.g. `dlopen`.
    pub call: &'static str,
    /// What the OS said, when it said anything.
    pub detail: String,
}

impl DylibError {
    fn new(call: &'static str, detail: impl Into<String>) -> Self {
        Self {
            call,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for DylibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed", self.call)
    }
}

impl std::error::Error for DylibError {}

/// An open dynamic library; closed on drop.
#[derive(Debug)]
pub struct DynamicLibrary {
    handle: NonNull<c_void>,
}

// SAFETY: a module handle is a process-wide token; the loader APIs that use
// it (dlsym/dlclose, GetProcAddress/FreeLibrary) are thread-safe.
unsafe impl Send for DynamicLibrary {}
unsafe impl Sync for DynamicLibrary {}

impl DynamicLibrary {
    /// Open the library at `path`.
    ///
    /// # Safety
    /// Loading runs the library's initialisers, which can do anything.
    pub unsafe fn open(path: &Path) -> Result<Self, DylibError> {
        unsafe { sys::open(path) }.map(|handle| Self { handle })
    }

    /// A handle to the running program itself (tests only).
    #[cfg(all(unix, test))]
    pub fn this() -> Result<Self, DylibError> {
        unsafe { sys::open_self() }.map(|handle| Self { handle })
    }

    /// The address of `name` (NUL-terminated) as a `T`, typically a function
    /// pointer.
    ///
    /// # Safety
    /// `T` must be pointer-sized and the right type for the symbol, and the
    /// value must not be used after this library is dropped.
    pub unsafe fn symbol<T: Copy>(&self, name: &[u8]) -> Result<T, DylibError> {
        assert_eq!(
            std::mem::size_of::<T>(),
            std::mem::size_of::<*mut c_void>(),
            "a symbol is read as a pointer-sized value"
        );
        assert_eq!(name.last(), Some(&0), "symbol name must be NUL-terminated");
        let address = unsafe { sys::symbol(self.handle, name) }?;
        // SAFETY: same size, checked above; the type is the caller's contract.
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&address) })
    }
}

impl Drop for DynamicLibrary {
    fn drop(&mut self) {
        unsafe { sys::close(self.handle) };
    }
}

#[cfg(unix)]
mod sys {
    use super::DylibError;
    use std::ffi::{CStr, CString, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::NonNull;
    use std::sync::Mutex;

    /// dlerror() state is per thread on most libcs but not all; serialise
    /// the call-and-read pairs so a message always belongs to its call.
    static DLERROR: Mutex<()> = Mutex::new(());

    /// The pending dlerror() text, attributed to `call`.
    fn last_error(call: &'static str) -> DylibError {
        // SAFETY: dlerror returns null or a NUL-terminated string.
        let msg = unsafe { libc::dlerror() };
        if msg.is_null() {
            DylibError::new(call, "")
        } else {
            DylibError::new(call, unsafe { CStr::from_ptr(msg) }.to_string_lossy())
        }
    }

    pub unsafe fn open(path: &Path) -> Result<NonNull<c_void>, DylibError> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| DylibError::new("dlopen", "library path contains a NUL byte"))?;
        let _guard = DLERROR.lock().unwrap_or_else(|e| e.into_inner());
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
        NonNull::new(handle).ok_or_else(|| last_error("dlopen"))
    }

    #[cfg(test)]
    pub unsafe fn open_self() -> Result<NonNull<c_void>, DylibError> {
        let _guard = DLERROR.lock().unwrap_or_else(|e| e.into_inner());
        let handle = unsafe { libc::dlopen(std::ptr::null(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
        NonNull::new(handle).ok_or_else(|| last_error("dlopen"))
    }

    pub unsafe fn symbol(handle: NonNull<c_void>, name: &[u8]) -> Result<*mut c_void, DylibError> {
        let _guard = DLERROR.lock().unwrap_or_else(|e| e.into_inner());
        // A symbol can legitimately be null, so clear dlerror first and treat
        // only a reported error as failure.
        unsafe { libc::dlerror() };
        let address = unsafe { libc::dlsym(handle.as_ptr(), name.as_ptr().cast()) };
        if address.is_null() {
            let err = last_error("dlsym");
            if !err.detail.is_empty() {
                return Err(err);
            }
        }
        Ok(address)
    }

    pub unsafe fn close(handle: NonNull<c_void>) {
        let _guard = DLERROR.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { libc::dlclose(handle.as_ptr()) };
    }
}

#[cfg(windows)]
mod sys {
    use super::DylibError;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::NonNull;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SetThreadErrorMode,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW};

    fn os_error(call: &'static str) -> DylibError {
        DylibError::new(call, std::io::Error::last_os_error().to_string())
    }

    pub unsafe fn open(path: &Path) -> Result<NonNull<c_void>, DylibError> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        if wide[..wide.len() - 1].contains(&0) {
            return Err(DylibError::new(
                "LoadLibraryExW",
                "library path contains a NUL character",
            ));
        }
        let mut previous = 0u32;
        let set = unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut previous) } != 0;
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0) };
        let result = NonNull::new(module.cast()).ok_or_else(|| os_error("LoadLibraryExW"));
        if set {
            unsafe { SetThreadErrorMode(previous, std::ptr::null_mut()) };
        }
        result
    }

    pub unsafe fn symbol(handle: NonNull<c_void>, name: &[u8]) -> Result<*mut c_void, DylibError> {
        match unsafe { GetProcAddress(handle.as_ptr().cast(), name.as_ptr()) } {
            Some(f) => Ok(f as *mut c_void),
            None => Err(os_error("GetProcAddress")),
        }
    }

    pub unsafe fn close(handle: NonNull<c_void>) {
        unsafe { FreeLibrary(handle.as_ptr().cast()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn this_program_resolves_a_libc_symbol() {
        let lib = DynamicLibrary::this().expect("open self");
        let strlen: unsafe extern "C" fn(*const std::ffi::c_char) -> usize =
            unsafe { lib.symbol(b"strlen\0") }.expect("strlen");
        assert_eq!(unsafe { strlen(c"four".as_ptr()) }, 4);
    }

    #[cfg(unix)]
    #[test]
    fn missing_symbol_is_an_error_with_text() {
        let lib = DynamicLibrary::this().expect("open self");
        let err = unsafe { lib.symbol::<usize>(b"fission_no_such_symbol_xyz\0") }.unwrap_err();
        assert_eq!(err.to_string(), "dlsym failed");
        assert!(err.detail.contains("fission_no_such_symbol_xyz"), "{err:?}");
    }

    #[test]
    fn missing_library_is_an_error_with_text() {
        let err = unsafe { DynamicLibrary::open(Path::new("/nonexistent/fission/libnope.so")) }
            .unwrap_err();
        let call = if cfg!(windows) {
            "LoadLibraryExW"
        } else {
            "dlopen"
        };
        assert_eq!(err.to_string(), format!("{call} failed"));
        assert!(!err.detail.is_empty(), "{err:?}");
    }

    #[cfg(unix)]
    #[test]
    #[should_panic(expected = "NUL-terminated")]
    fn symbol_names_must_be_nul_terminated() {
        let lib = DynamicLibrary::this().expect("open self");
        let _ = unsafe { lib.symbol::<usize>(b"strlen") };
    }

    /// Error text must match what the replaced crate showed, because it is
    /// part of the "Failed to open plugin" message.
    #[cfg(unix)]
    #[test]
    fn error_text_matches_libloading() {
        let missing = Path::new("/nonexistent/fission/libnope.so");
        let ours = unsafe { DynamicLibrary::open(missing) }
            .unwrap_err()
            .to_string();
        let theirs = unsafe { libloading::Library::new(missing) }
            .unwrap_err()
            .to_string();
        assert_eq!(ours, theirs);

        let lib = DynamicLibrary::this().expect("open self");
        let ours = unsafe { lib.symbol::<usize>(b"fission_no_such_symbol_xyz\0") }
            .unwrap_err()
            .to_string();
        let other = libloading::Library::from(libloading::os::unix::Library::this());
        let theirs = unsafe { other.get::<usize>(b"fission_no_such_symbol_xyz\0") }
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert_eq!(ours, theirs);
    }
}

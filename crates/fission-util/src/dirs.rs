//! Per-user platform directories (home, cache, config, data).
//!
//! | Function | Linux and other Unix | macOS | Windows |
//! |---|---|---|---|
//! | [`home_dir`] | `$HOME` | `$HOME` | `{FOLDERID_Profile}` |
//! | [`cache_dir`] | `$XDG_CACHE_HOME` or `~/.cache` | `~/Library/Caches` | `{FOLDERID_LocalAppData}` |
//! | [`config_dir`] | `$XDG_CONFIG_HOME` or `~/.config` | `~/Library/Application Support` | `{FOLDERID_RoamingAppData}` |
//! | [`data_dir`] | `$XDG_DATA_HOME` or `~/.local/share` | `~/Library/Application Support` | `{FOLDERID_RoamingAppData}` |
//! | [`data_local_dir`] | same as `data_dir` | same as `data_dir` | `{FOLDERID_LocalAppData}` |
//!
//! On Unix an empty `$HOME` counts as unset and the password database entry
//! for the current user is used instead. An `XDG_*` variable is used only
//! when it holds an absolute path (XDG Base Directory Specification), else
//! the `~`-relative default applies.

use std::ffi::OsString;
use std::path::PathBuf;

/// Which rule set [`resolve`] applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    Xdg,
    Apple,
}

/// One of the directories above.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Cache,
    Config,
    Data,
    DataLocal,
}

/// The Unix rules, given `$HOME` (already resolved) and an environment lookup.
pub fn resolve(
    flavor: Flavor,
    kind: Kind,
    home: Option<PathBuf>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    let home = home?;
    match flavor {
        Flavor::Apple => Some(match kind {
            Kind::Cache => home.join("Library/Caches"),
            Kind::Config | Kind::Data | Kind::DataLocal => home.join("Library/Application Support"),
        }),
        Flavor::Xdg => {
            let (var, default) = match kind {
                Kind::Cache => ("XDG_CACHE_HOME", ".cache"),
                Kind::Config => ("XDG_CONFIG_HOME", ".config"),
                Kind::Data | Kind::DataLocal => ("XDG_DATA_HOME", ".local/share"),
            };
            Some(
                env(var)
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .unwrap_or_else(|| home.join(default)),
            )
        }
    }
}

/// `$HOME` if set and non-empty, else `fallback()`.
pub fn home_from(
    home_var: Option<OsString>,
    fallback: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    match home_var {
        Some(h) if !h.is_empty() => Some(PathBuf::from(h)),
        _ => fallback(),
    }
}

#[cfg(unix)]
const FLAVOR: Flavor = if cfg!(target_os = "macos") {
    Flavor::Apple
} else {
    Flavor::Xdg
};

#[cfg(unix)]
pub fn home_dir() -> Option<PathBuf> {
    home_from(std::env::var_os("HOME"), unix::passwd_home)
}

#[cfg(unix)]
fn unix_dir(kind: Kind) -> Option<PathBuf> {
    resolve(FLAVOR, kind, home_dir(), |v| std::env::var_os(v))
}

#[cfg(unix)]
pub fn cache_dir() -> Option<PathBuf> {
    unix_dir(Kind::Cache)
}
#[cfg(unix)]
pub fn config_dir() -> Option<PathBuf> {
    unix_dir(Kind::Config)
}
#[cfg(unix)]
pub fn data_dir() -> Option<PathBuf> {
    unix_dir(Kind::Data)
}
#[cfg(unix)]
pub fn data_local_dir() -> Option<PathBuf> {
    unix_dir(Kind::DataLocal)
}

#[cfg(unix)]
mod unix {
    use std::ffi::{CStr, OsString};
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;

    /// The current user's home directory from the password database.
    pub fn passwd_home() -> Option<PathBuf> {
        let mut buf = vec![0u8; 1024];
        loop {
            // SAFETY: `libc::passwd` is a plain C struct; all-zero (null
            // pointers, zero ids) is a valid value.
            let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            // SAFETY: getpwuid_r writes only into `pw` and `buf`, both sized
            // as passed; `result` is null or points to `pw`. `buf` is not
            // resized until the next iteration, which also rebuilds `pw`.
            let rc = unsafe {
                libc::getpwuid_r(
                    libc::getuid(),
                    &mut pw,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf.len() < 1 << 20 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 || result.is_null() || pw.pw_dir.is_null() {
                return None;
            }
            // SAFETY: pw_dir points into `buf` and is NUL-terminated.
            let bytes = unsafe { CStr::from_ptr(pw.pw_dir) }.to_bytes().to_vec();
            if bytes.is_empty() {
                return None;
            }
            return Some(PathBuf::from(OsString::from_vec(bytes)));
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_RoamingAppData, SHGetKnownFolderPath,
    };
    use windows_sys::core::GUID;

    fn known_folder(id: &GUID) -> Option<PathBuf> {
        let mut raw: *mut u16 = std::ptr::null_mut();
        // SAFETY: on success `raw` is a NUL-terminated wide string that the
        // caller frees with CoTaskMemFree, which happens on every path below.
        let hr = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut raw) };
        let path = if hr == 0 && !raw.is_null() {
            // SAFETY: `raw` is non-null and, because `hr == 0`, a NUL-terminated
            // wide string; `take_while` stops at the terminator, so no read
            // goes past it.
            let len = (0..).take_while(|&i| unsafe { *raw.add(i) } != 0).count();
            // SAFETY: `raw[..len]` is initialised memory inside that string
            // (a CoTaskMemAlloc block, aligned for `u16`), and it is not freed
            // until after `PathBuf` has copied it.
            let wide = unsafe { std::slice::from_raw_parts(raw, len) };
            Some(PathBuf::from(OsString::from_wide(wide)))
        } else {
            None
        };
        // SAFETY: `raw` is null or the buffer SHGetKnownFolderPath returned,
        // which the caller must free whether or not the call succeeded;
        // CoTaskMemFree accepts null, this is the only free, and `raw` is not
        // used afterwards.
        unsafe { CoTaskMemFree(raw.cast()) };
        path
    }

    pub fn home_dir() -> Option<PathBuf> {
        known_folder(&FOLDERID_Profile)
    }
    pub fn local_app_data() -> Option<PathBuf> {
        known_folder(&FOLDERID_LocalAppData)
    }
    pub fn roaming_app_data() -> Option<PathBuf> {
        known_folder(&FOLDERID_RoamingAppData)
    }
}

#[cfg(windows)]
pub fn home_dir() -> Option<PathBuf> {
    windows::home_dir()
}
#[cfg(windows)]
pub fn cache_dir() -> Option<PathBuf> {
    windows::local_app_data()
}
#[cfg(windows)]
pub fn config_dir() -> Option<PathBuf> {
    windows::roaming_app_data()
}
#[cfg(windows)]
pub fn data_dir() -> Option<PathBuf> {
    windows::roaming_app_data()
}
#[cfg(windows)]
pub fn data_local_dir() -> Option<PathBuf> {
    windows::local_app_data()
}

#[cfg(not(any(unix, windows)))]
pub fn home_dir() -> Option<PathBuf> {
    None
}
#[cfg(not(any(unix, windows)))]
pub fn cache_dir() -> Option<PathBuf> {
    None
}
#[cfg(not(any(unix, windows)))]
pub fn config_dir() -> Option<PathBuf> {
    None
}
#[cfg(not(any(unix, windows)))]
pub fn data_dir() -> Option<PathBuf> {
    None
}
#[cfg(not(any(unix, windows)))]
pub fn data_local_dir() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn xdg_defaults_under_home() {
        let home = Some(PathBuf::from("/home/u"));
        let none = env(&[]);
        assert_eq!(
            resolve(Flavor::Xdg, Kind::Cache, home.clone(), &none),
            Some("/home/u/.cache".into())
        );
        assert_eq!(
            resolve(Flavor::Xdg, Kind::Config, home.clone(), &none),
            Some("/home/u/.config".into())
        );
        assert_eq!(
            resolve(Flavor::Xdg, Kind::Data, home.clone(), &none),
            Some("/home/u/.local/share".into())
        );
        assert_eq!(
            resolve(Flavor::Xdg, Kind::DataLocal, home, &none),
            Some("/home/u/.local/share".into())
        );
    }

    #[test]
    fn xdg_variables_win_only_when_absolute() {
        let home = Some(PathBuf::from("/home/u"));
        let set = env(&[
            ("XDG_CACHE_HOME", "/c"),
            ("XDG_CONFIG_HOME", "relative/cfg"),
            ("XDG_DATA_HOME", ""),
        ]);
        assert_eq!(
            resolve(Flavor::Xdg, Kind::Cache, home.clone(), &set),
            Some("/c".into())
        );
        assert_eq!(
            resolve(Flavor::Xdg, Kind::Config, home.clone(), &set),
            Some("/home/u/.config".into())
        );
        assert_eq!(
            resolve(Flavor::Xdg, Kind::Data, home, &set),
            Some("/home/u/.local/share".into())
        );
    }

    #[test]
    fn apple_layout_ignores_xdg() {
        let home = Some(PathBuf::from("/Users/u"));
        let set = env(&[("XDG_CACHE_HOME", "/c"), ("XDG_CONFIG_HOME", "/cfg")]);
        assert_eq!(
            resolve(Flavor::Apple, Kind::Cache, home.clone(), &set),
            Some("/Users/u/Library/Caches".into())
        );
        for kind in [Kind::Config, Kind::Data, Kind::DataLocal] {
            assert_eq!(
                resolve(Flavor::Apple, kind, home.clone(), &set),
                Some("/Users/u/Library/Application Support".into())
            );
        }
    }

    #[test]
    fn no_home_means_no_directories() {
        for flavor in [Flavor::Xdg, Flavor::Apple] {
            assert_eq!(
                resolve(flavor, Kind::Cache, None, env(&[("XDG_CACHE_HOME", "/c")])),
                None
            );
        }
    }

    #[test]
    fn empty_home_falls_back() {
        assert_eq!(
            home_from(Some(OsString::from("/h")), || None),
            Some("/h".into())
        );
        assert_eq!(
            home_from(Some(OsString::new()), || Some("/pw".into())),
            Some("/pw".into())
        );
        assert_eq!(home_from(None, || Some("/pw".into())), Some("/pw".into()));
    }

    #[cfg(unix)]
    #[test]
    fn passwd_home_is_an_absolute_path() {
        if let Some(home) = unix::passwd_home() {
            assert!(home.is_absolute(), "{home:?}");
        }
    }
}

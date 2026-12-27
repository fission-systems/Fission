//! Windows API signature lookup and type-name conversion.
//!
//! This module owns the external signature-resource boundary used by the
//! call-site propagation passes. The parent module re-exports the public
//! lookup helpers to preserve the existing normalize API.

use crate::prelude::*;
use fission_midend_core::ir::StringLiteralWidth;
use fission_signatures::{ApiSignature, SIGNATURE_RESOURCES, symbol_for_win_api_database_lookup};

/// Convert a Windows API type name string to a `NirType`, or `None` for
/// unconstrained types (void, variadic, …).
fn strip_c_qualifiers(name: &str) -> &str {
    let mut s = name.trim();
    loop {
        if let Some(rest) = s.strip_prefix("const ") {
            s = rest.trim();
        } else if let Some(rest) = s.strip_prefix("volatile ") {
            s = rest.trim();
        } else if let Some(rest) = s.strip_prefix("restrict ") {
            s = rest.trim();
        } else if let Some(rest) = s.strip_suffix(" const") {
            s = rest.trim();
        } else if let Some(rest) = s.strip_suffix(" volatile") {
            s = rest.trim();
        } else if let Some(rest) = s.strip_suffix(" restrict") {
            s = rest.trim();
        } else {
            return s;
        }
    }
}

pub fn win_type_name_to_nir(name: &str) -> Option<NirType> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }

    // Strip C qualifiers (`const`, `volatile`, `restrict`).
    let unqualified = strip_c_qualifiers(name);
    if unqualified.is_empty() {
        return None;
    }

    // Pointer types first: strip one `*` at a time so `char**` stays
    // `Ptr(Ptr(char))` and `const char*` stays `Ptr(char)`.
    if let Some(rest) = unqualified.strip_suffix('*') {
        let inner_name = strip_c_qualifiers(rest);
        let inner = if inner_name.is_empty() || matches!(inner_name, "VOID" | "void") {
            NirType::Unknown
        } else {
            win_type_name_to_nir(inner_name).unwrap_or(NirType::Unknown)
        };
        return Some(NirType::Ptr(Box::new(inner)));
    }

    let nir = match unqualified {
        // Void — no constraint.
        "void" | "VOID" => return None,
        // 32-bit unsigned integers.
        "DWORD" | "UINT" | "ULONG" | "UINT32" | "ULONG32" | "DWORD32" | "unsigned int"
        | "unsigned" | "uint32_t" | "__uint32_t" | "uid_t" | "__uid_t" | "gid_t" | "__gid_t"
        | "mode_t" | "__mode_t" | "socklen_t" | "__socklen_t" | "uint" => NirType::Int {
            bits: 32,
            signed: false,
        },
        // 32-bit signed integers.
        "INT" | "LONG" | "INT32" | "LONG32" | "int" | "signed int" | "signed" | "int32_t"
        | "__int32_t" | "pid_t" | "__pid_t" => NirType::Int {
            bits: 32,
            signed: true,
        },
        // BOOL is signed int32 in Windows ABI; C99 bool is 1-byte unsigned.
        "BOOL" => NirType::Int {
            bits: 32,
            signed: true,
        },
        "bool" | "_Bool" => NirType::Bool,
        // 16-bit.
        "WORD" | "USHORT" | "UINT16" | "unsigned short" | "uint16_t" | "__uint16_t" | "ushort" => {
            NirType::Int {
                bits: 16,
                signed: false,
            }
        }
        "SHORT" | "INT16" | "short" | "signed short" | "short int" | "int16_t" | "__int16_t" => {
            NirType::Int {
                bits: 16,
                signed: true,
            }
        }
        // 8-bit.
        "BYTE" | "UCHAR" | "UINT8" | "BOOLEAN" | "unsigned char" | "uint8_t" | "__uint8_t"
        | "uchar" => NirType::Int {
            bits: 8,
            signed: false,
        },
        "CHAR" | "INT8" | "char" | "signed char" | "int8_t" | "__int8_t" => NirType::Int {
            bits: 8,
            signed: true,
        },
        // 64-bit unsigned.
        "QWORD"
        | "UINT64"
        | "ULONG64"
        | "DWORD64"
        | "ULONGLONG"
        | "ULONG_PTR"
        | "SIZE_T"
        | "UINT_PTR"
        | "unsigned long"
        | "unsigned long int"
        | "unsigned long long"
        | "unsigned long long int"
        | "size_t"
        | "uint64_t"
        | "__uint64_t"
        | "uintptr_t"
        | "__uintptr_t" => NirType::Int {
            bits: 64,
            signed: false,
        },
        // 64-bit signed.
        "LONGLONG" | "INT64" | "LONG64" | "LONG_PTR" | "SSIZE_T" | "INT_PTR" | "long"
        | "long int" | "long long" | "long long int" | "ssize_t" | "__ssize_t" | "ptrdiff_t"
        | "int64_t" | "__int64_t" | "intptr_t" | "__intptr_t" | "off_t" | "__off_t" | "time_t"
        | "__time_t" => NirType::Int {
            bits: 64,
            signed: true,
        },
        "WCHAR" | "wchar_t" | "TCHAR" => NirType::Int {
            bits: 16,
            signed: false,
        },
        // Generic pointer to void.
        "LPVOID" | "PVOID" | "HANDLE" => NirType::Ptr(Box::new(NirType::Unknown)),
        // Typed string pointers.
        "LPSTR" | "LPCSTR" | "PSTR" | "PCSTR" => NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        })),
        "LPWSTR" | "LPCWSTR" | "PWSTR" | "PCWSTR" => NirType::Ptr(Box::new(NirType::Int {
            bits: 16,
            signed: false,
        })),
        // Opaque Windows handle types — typed as Ptr to empty Aggregate.
        "HWND"
        | "HMODULE"
        | "HINSTANCE"
        | "HKEY"
        | "HFILE"
        | "HBITMAP"
        | "HBRUSH"
        | "HFONT"
        | "HPEN"
        | "HICON"
        | "HCURSOR"
        | "HMENU"
        | "HRGN"
        | "HDC"
        | "HGLOBAL"
        | "HLOCAL"
        | "HRSRC"
        | "HWINSTA"
        | "HDESK"
        | "HPALETTE"
        | "HENHMETAFILE"
        | "HMETAFILE"
        | "HCOLORSPACE"
        | "HCONV"
        | "HCONVLIST"
        | "HDDEDATA"
        | "HDDERESERVATION"
        | "HSZ"
        | "HHOOK"
        | "HMONITOR"
        | "HWINEVENTHOOK"
        | "HPOWERNOTIFY"
        | "SC_HANDLE"
        | "SERVICE_STATUS_HANDLE" => NirType::Ptr(Box::new(NirType::Aggregate {
            size: 0,
            fields: vec![],
        })),
        // NTSTATUS / HRESULT: signed 32-bit.
        "NTSTATUS" | "HRESULT" => NirType::Int {
            bits: 32,
            signed: true,
        },
        // MSVC va_list (opaque; model as generic pointer).
        "va_list" => NirType::Ptr(Box::new(NirType::Unknown)),
        // Unknown / not yet mapped → no constraint.
        _ => return None,
    };
    Some(nir)
}

pub fn is_known_api_signature(name: &str) -> bool {
    api_signature_via_import_aliases(name).is_some()
}

/// The character width a known API reads a C string with through its
/// parameter `index`: narrow for `LPCSTR`/`char *`, UTF-16 for
/// `LPCWSTR`/`wchar_t *`. `None` for any other parameter, an unknown API, or
/// an index past its parameters.
///
/// Only character types count. A `BYTE *` or `void *` parameter reads bytes,
/// not text, and says nothing about how a literal passed there is spelled.
pub fn api_param_string_literal_width(name: &str, index: usize) -> Option<StringLiteralWidth> {
    let param = api_signature_via_import_aliases(name)?.params.get(index)?;
    string_pointer_width(&param.type_name)
}

fn string_pointer_width(type_name: &str) -> Option<StringLiteralWidth> {
    let name = type_name.trim();
    match name {
        "LPSTR" | "LPCSTR" | "PSTR" | "PCSTR" => return Some(StringLiteralWidth::Narrow),
        "LPWSTR" | "LPCWSTR" | "PWSTR" | "PCWSTR" => return Some(StringLiteralWidth::Utf16),
        _ => {}
    }
    let pointee = name.strip_suffix('*')?.trim();
    let pointee = pointee.strip_prefix("const ").unwrap_or(pointee).trim();
    match pointee {
        "CHAR" | "char" => Some(StringLiteralWidth::Narrow),
        "WCHAR" | "wchar_t" => Some(StringLiteralWidth::Utf16),
        _ => None,
    }
}

pub fn api_signature(name: &str) -> Option<&'static ApiSignature> {
    SIGNATURE_RESOURCES.api_signature(name)
}

#[inline]
pub(super) fn api_signature_via_import_aliases(name: &str) -> Option<&'static ApiSignature> {
    api_signature(name)
        .or_else(|| symbol_for_win_api_database_lookup(name).and_then(|flat| api_signature(flat)))
}

/// Return the NirType implied by the API signature's return type string.
/// Returns `None` when the return type is void or not mappable.
pub(super) fn resolve_return_ty(ret_type_str: &str) -> Option<NirType> {
    win_type_name_to_nir(ret_type_str)
}

#[cfg(test)]
mod tests {
    use super::{StringLiteralWidth, string_pointer_width, win_type_name_to_nir};
    use crate::prelude::NirType;

    #[test]
    fn only_character_pointers_name_a_string_width() {
        for (name, width) in [
            ("LPCWSTR", Some(StringLiteralWidth::Utf16)),
            ("WCHAR *", Some(StringLiteralWidth::Utf16)),
            ("const wchar_t*", Some(StringLiteralWidth::Utf16)),
            ("LPCSTR", Some(StringLiteralWidth::Narrow)),
            ("char *", Some(StringLiteralWidth::Narrow)),
            ("BYTE *", None),
            ("LPVOID", None),
            ("WCHAR", None),
            ("DWORD", None),
        ] {
            assert_eq!(string_pointer_width(name), width, "{name}");
        }
    }

    #[test]
    fn unsigned_char_pointer_type_is_an_unsigned_byte_pointer() {
        assert_eq!(
            win_type_name_to_nir("unsigned char*"),
            Some(NirType::Ptr(Box::new(NirType::Int {
                bits: 8,
                signed: false,
            })))
        );
    }

    #[test]
    fn parses_const_nested_pointers_and_c_scalars() {
        let char_ty = NirType::Int {
            bits: 8,
            signed: true,
        };
        assert_eq!(
            win_type_name_to_nir("const char *"),
            Some(NirType::Ptr(Box::new(char_ty.clone())))
        );
        assert_eq!(
            win_type_name_to_nir("char **"),
            Some(NirType::Ptr(Box::new(NirType::Ptr(Box::new(char_ty)))))
        );
        assert_eq!(
            win_type_name_to_nir("size_t"),
            Some(NirType::Int {
                bits: 64,
                signed: false,
            })
        );
        assert_eq!(
            win_type_name_to_nir("ssize_t"),
            Some(NirType::Int {
                bits: 64,
                signed: true,
            })
        );
        assert_eq!(
            win_type_name_to_nir("long int"),
            Some(NirType::Int {
                bits: 64,
                signed: true,
            })
        );
        assert_eq!(
            win_type_name_to_nir("short"),
            Some(NirType::Int {
                bits: 16,
                signed: true,
            })
        );
        assert_eq!(win_type_name_to_nir("_Bool"), Some(NirType::Bool));
        assert_eq!(
            win_type_name_to_nir("__int32_t**"),
            Some(NirType::Ptr(Box::new(NirType::Ptr(Box::new(
                NirType::Int {
                    bits: 32,
                    signed: true,
                }
            )))))
        );
        assert_eq!(
            win_type_name_to_nir("__mode_t"),
            Some(NirType::Int {
                bits: 32,
                signed: false,
            })
        );
    }
}

#[cfg(test)]
mod string_param_tests {
    use super::{StringLiteralWidth, api_param_string_literal_width};

    /// The bundled type library is what the builder asks; pin that it answers
    /// for both halves of an A/W pair.
    #[test]
    fn the_type_library_names_the_string_width_of_an_api_parameter() {
        assert_eq!(
            api_param_string_literal_width("GetEnvironmentVariableW", 0),
            Some(StringLiteralWidth::Utf16)
        );
        assert_eq!(
            api_param_string_literal_width("GetEnvironmentVariableA", 0),
            Some(StringLiteralWidth::Narrow)
        );
        // `nSize` is a DWORD.
        assert_eq!(
            api_param_string_literal_width("GetEnvironmentVariableW", 2),
            None
        );
        assert_eq!(api_param_string_literal_width("no_such_api", 0), None);
    }
}

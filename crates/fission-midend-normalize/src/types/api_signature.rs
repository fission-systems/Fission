//! Windows API signature lookup and type-name conversion.
//!
//! This module owns the external signature-resource boundary used by the
//! call-site propagation passes. The parent module re-exports the public
//! lookup helpers to preserve the existing normalize API.

use crate::prelude::*;
use fission_midend_core::ir::StringLiteralWidth;
use fission_signatures::{ApiSignature, SIGNATURE_RESOURCES, symbol_for_win_api_database_lookup};

/// The widths a C type name leaves to the target's data model.
#[derive(Debug, Clone, Copy)]
pub struct CDataModel {
    pointer_bits: u32,
    /// `None` when only the pointer width is known and it does not decide
    /// `long`: 64 bits under LP64, 32 under LLP64.
    long_bits: Option<u32>,
}

impl CDataModel {
    pub fn of(func: &PreHirFunction) -> Self {
        let mut model = Self::from_pointer_bits(if func.is_64bit { 64 } else { 32 });
        if model.long_bits.is_none() {
            let llp64 = func.calling_convention == CallingConvention::WindowsX64;
            model.long_bits = Some(if llp64 { 32 } else { 64 });
        }
        model
    }

    pub fn from_pointer_bits(pointer_bits: u32) -> Self {
        Self {
            pointer_bits,
            long_bits: (pointer_bits == 32).then_some(32),
        }
    }
}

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

/// Whether C arithmetic on a pointer of type `ty` counts more than bytes.
///
/// A pointer read through another one stays a machine word, and arithmetic on
/// that word counts bytes. Declared `ushort **`, C reads the word as a
/// `ushort *` and scales the same arithmetic by two, so such a pointee is left
/// open.
fn steps_by_more_than_a_byte(ty: &NirType) -> bool {
    matches!(ty, NirType::Ptr(target)
        if !matches!(**target, NirType::Unknown | NirType::Bool | NirType::Int { bits: 8, .. }))
}

/// Convert a C or Windows API type name to a `NirType`, or `None` for
/// unconstrained types (void, variadic, …) and for names `model` does not
/// give a width.
pub fn win_type_name_to_nir(name: &str, model: CDataModel) -> Option<NirType> {
    let int = |bits, signed| Some(NirType::Int { bits, signed });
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
        let inner = match inner_name {
            // Read as UTF-16 in every table, as `string_pointer_width` does.
            "wchar_t" => int(16, false),
            _ => win_type_name_to_nir(inner_name, model),
        }
        .filter(|inner| !steps_by_more_than_a_byte(inner))
        .unwrap_or(NirType::Unknown);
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
        // 64-bit in every data model.
        "QWORD"
        | "UINT64"
        | "ULONG64"
        | "DWORD64"
        | "ULONGLONG"
        | "unsigned long long"
        | "unsigned long long int"
        | "uint64_t"
        | "__uint64_t" => return int(64, false),
        "LONGLONG" | "INT64" | "LONG64" | "long long" | "long long int" | "int64_t"
        | "__int64_t" => return int(64, true),
        // As wide as a pointer.
        "ULONG_PTR" | "SIZE_T" | "UINT_PTR" | "size_t" | "uintptr_t" | "__uintptr_t" => {
            return int(model.pointer_bits, false);
        }
        "LONG_PTR" | "SSIZE_T" | "INT_PTR" | "ssize_t" | "__ssize_t" | "ptrdiff_t" | "intptr_t"
        | "__intptr_t" => return int(model.pointer_bits, true),
        "unsigned long" | "unsigned long int" => return int(model.long_bits?, false),
        "long" | "long int" => return int(model.long_bits?, true),
        // 64-bit where `long` is. Elsewhere the platform and its release
        // choose (large-file and 64-bit time builds), and the name does not say.
        "off_t" | "__off_t" | "time_t" | "__time_t" if model.long_bits == Some(64) => {
            return int(64, true);
        }
        // `wchar_t` is 32-bit outside Windows, so only the Windows names say.
        "WCHAR" | "TCHAR" => return int(16, false),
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
pub(super) fn resolve_return_ty(ret_type_str: &str, model: CDataModel) -> Option<NirType> {
    win_type_name_to_nir(ret_type_str, model)
}

#[cfg(test)]
mod tests {
    use super::{CDataModel, StringLiteralWidth, string_pointer_width};
    use crate::prelude::{CallingConvention, NirType, PreHirFunction};

    fn win_type_name_to_nir(name: &str) -> Option<NirType> {
        let lp64 = PreHirFunction {
            is_64bit: true,
            ..Default::default()
        };
        super::win_type_name_to_nir(name, CDataModel::of(&lp64))
    }

    /// `long`, `size_t` and `time_t` are not one width: ILP32 makes the first
    /// two 32-bit and leaves the third open, LLP64 keeps `long` at 32.
    #[test]
    fn data_model_decides_the_widths_c_leaves_open() {
        let bits = |is_64bit, calling_convention, name: &str| {
            let func = PreHirFunction {
                is_64bit,
                calling_convention,
                ..Default::default()
            };
            match super::win_type_name_to_nir(name, CDataModel::of(&func)) {
                Some(NirType::Int { bits, .. }) => Some(bits),
                Some(NirType::Ptr(inner)) => match *inner {
                    NirType::Int { bits, .. } => Some(bits),
                    _ => None,
                },
                _ => None,
            }
        };
        use CallingConvention::{Arm32, SystemVAmd64, WindowsX64, X86_32};
        for (is_64bit, convention, long, size, time) in [
            (true, SystemVAmd64, 64, 64, Some(64)),
            (true, WindowsX64, 32, 64, None),
            (false, X86_32, 32, 32, None),
            (false, Arm32, 32, 32, None),
        ] {
            let bits = |name| bits(is_64bit, convention, name);
            assert_eq!(bits("long"), Some(long), "{convention:?}");
            assert_eq!(bits("unsigned long *"), Some(long), "{convention:?}");
            assert_eq!(bits("size_t"), Some(size), "{convention:?}");
            assert_eq!(bits("SSIZE_T"), Some(size), "{convention:?}");
            assert_eq!(bits("time_t"), time, "{convention:?}");
            assert_eq!(bits("off_t *"), time, "{convention:?}");
            assert_eq!(bits("long long"), Some(64), "{convention:?}");
            assert_eq!(bits("int"), Some(32), "{convention:?}");
            assert_eq!(bits("wchar_t"), None, "{convention:?}");
        }
        // The pointer width alone does not say how wide `long` is at 64 bits.
        let pointers_only = CDataModel::from_pointer_bits(64);
        assert_eq!(super::win_type_name_to_nir("long", pointers_only), None);
    }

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
        // `*p` stays a machine word whose arithmetic counts bytes; only a
        // byte-wide pointee makes C count the same.
        for scaled in ["__int32_t**", "const ushort **", "char ***", "PWSTR*"] {
            assert_eq!(
                win_type_name_to_nir(scaled),
                Some(NirType::Ptr(Box::new(NirType::Unknown))),
                "{scaled}"
            );
        }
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

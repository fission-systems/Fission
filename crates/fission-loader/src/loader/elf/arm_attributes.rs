//! The ARM build attributes (`.ARM.attributes`, "Addenda to, and errata in,
//! the ABI for the Arm Architecture", `IHI 0045`), read for the one question
//! the ELF header cannot answer: is this an M-profile image, and if so which
//! instructions can it hold?
//!
//! `e_machine` is `EM_ARM` for Cortex-A and Cortex-M alike, and the A-profile
//! language lacks the M-profile system registers and the ARMv8-M instructions.

const TAG_FILE: u8 = 1;
const TAG_CPU_RAW_NAME: u64 = 4;
const TAG_CPU_NAME: u64 = 5;
const TAG_CPU_ARCH: u64 = 6;
const TAG_CPU_ARCH_PROFILE: u64 = 7;
const TAG_FP_ARCH: u64 = 10;
const TAG_COMPATIBILITY: u64 = 32;

/// The language an M-profile image needs, or `None` when the attributes do not
/// say it is one (absent, A or R profile, or not readable).
pub(super) fn m_profile_language(section: &[u8], little_endian: bool) -> Option<&'static str> {
    let attributes = file_attributes(section, little_endian)?;
    if attributes.profile != u64::from(b'M') {
        return None;
    }
    // Tag_CPU_arch: v8-M Baseline 16, v8-M Mainline 17, v8.1-M Mainline 21.
    let v8m = matches!(attributes.arch, 16 | 17 | 21);
    // Tag_FP_arch 7 and 8 are FP for ARMv8 (FPv5 on Cortex-M7, a v7E-M core):
    // VMAXNM, VMINNM, VSEL, VRINT*, VCVTA/N/P/M. The `Cortex` language has
    // none of them and reads their encodings as coprocessor operations; `v8-m`
    // has them and the M-profile system registers.
    let fpv5 = matches!(attributes.fp_arch, 7 | 8);
    Some(match (v8m || fpv5, little_endian) {
        (true, true) => "ARM:LE:32:v8-m",
        (true, false) => "ARM:BE:32:v8-m",
        (false, true) => "ARM:LE:32:Cortex",
        (false, false) => "ARM:BE:32:Cortex",
    })
}

/// The attributes of the whole file that choose the language; 0 when absent.
#[derive(Default)]
struct FileAttributes {
    /// `Tag_CPU_arch_profile`.
    profile: u64,
    /// `Tag_CPU_arch`.
    arch: u64,
    /// `Tag_FP_arch`.
    fp_arch: u64,
}

fn file_attributes(section: &[u8], little_endian: bool) -> Option<FileAttributes> {
    let word = |bytes: &[u8]| -> Option<usize> {
        let four: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
        Some(if little_endian {
            u32::from_le_bytes(four)
        } else {
            u32::from_be_bytes(four)
        } as usize)
    };
    // Format version 'A', then one length-prefixed subsection per vendor.
    let mut rest = section.strip_prefix(b"A")?;
    while !rest.is_empty() {
        let length = word(rest)?;
        let subsection = rest.get(4..length)?;
        rest = &rest[length..];
        let Some(mut groups) = subsection.strip_prefix(b"aeabi\0") else {
            continue;
        };
        while let Some(&tag) = groups.first() {
            let size = word(groups.get(1..)?)?;
            let body = groups.get(5..size)?;
            groups = &groups[size..];
            if tag == TAG_FILE {
                return parse_file_group(body);
            }
        }
    }
    None
}

fn parse_file_group(mut body: &[u8]) -> Option<FileAttributes> {
    let mut attributes = FileAttributes::default();
    while !body.is_empty() {
        let tag = uleb128(&mut body)?;
        // Tags above 32 follow their parity: odd is a string.
        let string = matches!(tag, TAG_CPU_RAW_NAME | TAG_CPU_NAME) || (tag > 32 && tag % 2 == 1);
        if string {
            skip_string(&mut body)?;
            continue;
        }
        let value = uleb128(&mut body)?;
        match tag {
            TAG_CPU_ARCH => attributes.arch = value,
            TAG_CPU_ARCH_PROFILE => attributes.profile = value,
            TAG_FP_ARCH => attributes.fp_arch = value,
            TAG_COMPATIBILITY => skip_string(&mut body)?,
            _ => {}
        }
    }
    Some(attributes)
}

fn uleb128(body: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = body.split_first()?;
        *body = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn skip_string(body: &mut &[u8]) -> Option<()> {
    let end = body.iter().position(|&b| b == 0)?;
    *body = &body[end + 1..];
    Some(())
}

#[cfg(test)]
mod tests {
    use super::m_profile_language;

    /// A file-scope `aeabi` subsection holding `attributes`.
    fn section(attributes: &[u8]) -> Vec<u8> {
        let group = 5 + attributes.len() as u32;
        let subsection = 4 + 6 + group;
        let mut out = vec![b'A'];
        out.extend(subsection.to_le_bytes());
        out.extend(b"aeabi\0");
        out.push(1);
        out.extend(group.to_le_bytes());
        out.extend(attributes);
        out
    }

    #[test]
    fn m_profile_images_name_their_language() {
        // Tag_CPU_name "8-M.MAIN", Tag_CPU_arch 17, Tag_CPU_arch_profile 'M'.
        let v8m = section(b"\x058-M.MAIN\0\x06\x11\x07M");
        assert_eq!(m_profile_language(&v8m, true), Some("ARM:LE:32:v8-m"));
        // v6S-M.
        let v6m = section(b"\x06\x0c\x07M");
        assert_eq!(m_profile_language(&v6m, true), Some("ARM:LE:32:Cortex"));
        // v7E-M with FPv4-SP (Cortex-M4F), then with FPv5 (Cortex-M7).
        let m4f = section(b"\x06\x0d\x07M\x0a\x06");
        assert_eq!(m_profile_language(&m4f, true), Some("ARM:LE:32:Cortex"));
        for fp_arch in [7, 8] {
            let m7 = section(&[6, 13, 7, b'M', 10, fp_arch]);
            assert_eq!(m_profile_language(&m7, true), Some("ARM:LE:32:v8-m"));
        }
        // v7-A stays with the header's choice.
        assert_eq!(m_profile_language(&section(b"\x06\x0a\x07A"), true), None);
        assert_eq!(m_profile_language(b"A\xff\xff\xff\xff", true), None);
        assert_eq!(m_profile_language(&[], true), None);
    }

    /// A sectioned ELF32 `EM_ARM` executable holding only `.ARM.attributes`.
    fn elf(attributes: &[u8]) -> Vec<u8> {
        let names: &[u8] = b"\0.ARM.attributes\0.shstrtab\0";
        let (attributes_at, names_at) = (52, 52 + attributes.len() as u32);
        let headers_at = names_at + names.len() as u32;
        let mut out = b"\x7fELF\x01\x01\x01".to_vec();
        out.resize(16, 0);
        let half = |out: &mut Vec<u8>, v: u16| out.extend(v.to_le_bytes());
        let word = |out: &mut Vec<u8>, v: u32| out.extend(v.to_le_bytes());
        half(&mut out, 2); // ET_EXEC
        half(&mut out, 40); // EM_ARM
        for v in [1, 0, 0, headers_at, 0x0500_0000] {
            word(&mut out, v);
        }
        for v in [52, 32, 0, 40, 3, 2] {
            half(&mut out, v);
        }
        out.extend(attributes);
        out.extend(names);
        // name, type, flags, addr, offset, size, link, info, align, entsize
        let sections = [
            [0; 10],
            [
                1,
                0x7000_0003,
                0,
                0,
                attributes_at,
                names_at - 52,
                0,
                0,
                1,
                0,
            ],
            [17, 3, 0, 0, names_at, names.len() as u32, 0, 0, 1, 0],
        ];
        for value in sections.into_iter().flatten() {
            word(&mut out, value);
        }
        out
    }

    #[test]
    fn loading_an_m_profile_elf_selects_its_language() {
        for (attributes, language) in [
            (&b"\x06\x11\x07M"[..], "ARM:LE:32:v8-m"),
            (&b"\x06\x0d\x07M"[..], "ARM:LE:32:Cortex"),
            (&b"\x06\x0d\x07M\x0a\x08"[..], "ARM:LE:32:v8-m"),
            (&b"\x06\x0a\x07A"[..], "ARM:LE:32:v8"),
        ] {
            let binary =
                crate::loader::LoadedBinary::from_bytes(elf(&section(attributes)), "m.elf".into())
                    .expect("load");
            let spec = binary.load_spec().expect("load spec");
            assert_eq!(spec.pair.language_id.as_str(), language);
        }
    }
}

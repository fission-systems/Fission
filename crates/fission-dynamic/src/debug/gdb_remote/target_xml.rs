//! Minimal pure-Rust parser for GDB `qXfer:features:read:target.xml`.
//!
//! Avoids adding an XML dependency crate while handling `<architecture>`,
//! `<osabi>`, `<reg .../>`, and `<xi:include href="..."/>` fragments from
//! QEMU, `gdbserver`, `lldb-server`, and OpenOCD stubs.

use std::collections::BTreeSet;

/// One register entry described by `target.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterDesc {
    /// GDB register name (e.g. `rax`, `rip`, `x0`, `pc`).
    pub name: String,
    /// GDB register number used by `p`/`P` packets.
    pub regnum: u32,
    /// Size in bytes (derived from `bitsize / 8`, minimum 1).
    pub byte_size: usize,
    /// Byte offset inside the packed `g`/`G` register packet.
    pub offset: usize,
    /// Optional register group (`general`, `vector`, `system`, ...).
    pub group: Option<String>,
}

/// Target description built from `target.xml` and any included fragments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetDescription {
    /// Target architecture reported by `<architecture>` (e.g. `i386:x86-64`, `aarch64`).
    pub architecture: Option<String>,
    /// Target OS ABI reported by `<osabi>` (e.g. `GNU/Linux`).
    pub osabi: Option<String>,
    /// Ordered register layout for `g`/`G` and `p`/`P`.
    pub registers: Vec<RegisterDesc>,
}

impl TargetDescription {
    /// Total byte length of a packed `g` packet covering all described registers.
    pub fn packed_byte_len(&self) -> usize {
        self.registers
            .iter()
            .map(|r| r.offset.saturating_add(r.byte_size))
            .max()
            .unwrap_or(0)
    }

    /// Look up a register description by name (ASCII case-insensitive).
    pub fn find_by_name(&self, name: &str) -> Option<&RegisterDesc> {
        self.registers
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(name))
    }

    /// Return the program counter register for this target description.
    pub fn pc_register(&self) -> Option<&RegisterDesc> {
        for candidate in ["rip", "eip", "pc", "ip"] {
            if let Some(desc) = self.find_by_name(candidate) {
                return Some(desc);
            }
        }
        None
    }

    /// Return the stack pointer register for this target description.
    pub fn sp_register(&self) -> Option<&RegisterDesc> {
        for candidate in ["rsp", "esp", "sp"] {
            if let Some(desc) = self.find_by_name(candidate) {
                return Some(desc);
            }
        }
        None
    }

    /// Whether the target appears to be big-endian based on its architecture string.
    pub fn is_big_endian(&self) -> bool {
        let Some(arch) = self.architecture.as_deref() else {
            return false;
        };
        let lower = arch.to_ascii_lowercase();
        lower.contains("be")
            || lower.contains("powerpc")
            || lower.contains("ppc")
            || lower.contains("s390")
            || lower.contains("sparc")
            || (lower.contains("mips") && !lower.contains("el") && !lower.contains("le"))
    }

    /// Parse `target.xml`, resolving `<xi:include href="..."/>` through `fetch`.
    ///
    /// Guards against circular includes and runaway inclusion counts.
    pub fn parse_with_includes<F>(root_xml: &str, mut fetch: F) -> Result<Self, String>
    where
        F: FnMut(&str) -> Result<Option<String>, String>,
    {
        const MAX_INCLUDES: usize = 32;
        let mut desc = TargetDescription::default();
        let mut visited = BTreeSet::new();
        visited.insert("target.xml".to_string());
        let mut next_regnum = 0u32;
        let mut next_offset = 0usize;
        let mut fetched_count = 0usize;

        parse_fragment(
            root_xml,
            &mut desc,
            &mut next_regnum,
            &mut next_offset,
            &mut visited,
            &mut fetched_count,
            MAX_INCLUDES,
            &mut fetch,
        )?;
        Ok(desc)
    }

    /// Parse a single XML fragment without following `<xi:include>` tags.
    pub fn parse_single(xml: &str) -> Result<Self, String> {
        Self::parse_with_includes(xml, |_| Ok(None))
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_fragment<F>(
    xml: &str,
    desc: &mut TargetDescription,
    next_regnum: &mut u32,
    next_offset: &mut usize,
    visited: &mut BTreeSet<String>,
    fetched_count: &mut usize,
    max_includes: usize,
    fetch: &mut F,
) -> Result<(), String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    let mut pos = 0;
    while let Some(rel_lt) = xml[pos..].find('<') {
        let lt = pos + rel_lt;
        let after_lt = &xml[lt + 1..];

        // Skip XML comments.
        if after_lt.starts_with("!--") {
            let Some(end_rel) = after_lt.find("-->") else {
                return Err("unterminated XML comment in target.xml".to_string());
            };
            pos = lt + 1 + end_rel + 3;
            continue;
        }
        // Skip XML declarations / processing instructions.
        if after_lt.starts_with('?') || after_lt.starts_with('!') {
            let Some(end_rel) = after_lt.find('>') else {
                return Err("unterminated XML declaration in target.xml".to_string());
            };
            pos = lt + 1 + end_rel + 1;
            continue;
        }

        let Some(gt_rel) = after_lt.find('>') else {
            return Err("unterminated XML tag in target.xml".to_string());
        };
        let tag_body = after_lt[..gt_rel].trim();
        let tag_end = lt + 1 + gt_rel + 1;
        pos = tag_end;

        if tag_body.starts_with('/') {
            continue;
        }

        let self_closing = tag_body.ends_with('/');
        let inner = tag_body.strip_suffix('/').unwrap_or(tag_body).trim();
        let (name, attrs_str) = split_tag_name(inner);

        match name {
            "architecture" if !self_closing => {
                if let Some((text, next_pos)) = read_element_text(xml, tag_end, "architecture") {
                    if desc.architecture.is_none() && !text.is_empty() {
                        desc.architecture = Some(text);
                    }
                    pos = next_pos;
                }
            }
            "osabi" if !self_closing => {
                if let Some((text, next_pos)) = read_element_text(xml, tag_end, "osabi") {
                    if desc.osabi.is_none() && !text.is_empty() {
                        desc.osabi = Some(text);
                    }
                    pos = next_pos;
                }
            }
            "xi:include" => {
                let Some(href) = parse_attr(attrs_str, "href") else {
                    continue;
                };
                if !visited.insert(href.clone()) {
                    return Err(format!("circular xi:include in target.xml: `{href}`"));
                }
                if *fetched_count >= max_includes {
                    return Err(format!(
                        "target.xml exceeded maximum xi:include limit ({max_includes})"
                    ));
                }
                *fetched_count += 1;
                if let Some(fragment) = fetch(&href)? {
                    parse_fragment(
                        &fragment,
                        desc,
                        next_regnum,
                        next_offset,
                        visited,
                        fetched_count,
                        max_includes,
                        fetch,
                    )?;
                }
            }
            "reg" => {
                let Some(reg_name) = parse_attr(attrs_str, "name") else {
                    continue;
                };
                let bitsize = match parse_attr(attrs_str, "bitsize") {
                    Some(raw) => raw.parse::<usize>().map_err(|e| {
                        format!("invalid bitsize `{raw}` for reg `{reg_name}`: {e}")
                    })?,
                    None => 64,
                };
                if bitsize == 0 {
                    return Err(format!("zero bitsize for reg `{reg_name}`"));
                }
                let byte_size = bitsize.div_ceil(8);
                let regnum = match parse_attr(attrs_str, "regnum") {
                    Some(raw) => parse_u32_auto(&raw)
                        .map_err(|e| format!("invalid regnum `{raw}` for reg `{reg_name}`: {e}"))?,
                    None => *next_regnum,
                };
                let group = parse_attr(attrs_str, "group");
                let offset = *next_offset;
                *next_offset = offset.saturating_add(byte_size);
                *next_regnum = regnum.saturating_add(1);

                desc.registers.push(RegisterDesc {
                    name: reg_name,
                    regnum,
                    byte_size,
                    offset,
                    group,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

fn split_tag_name(inner: &str) -> (&str, &str) {
    let split = inner
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(inner.len());
    (&inner[..split], inner[split..].trim())
}

fn read_element_text(xml: &str, start: usize, tag: &str) -> Option<(String, usize)> {
    let close = format!("</{tag}>");
    let end_rel = xml[start..].find(&close)?;
    let text = xml[start..start + end_rel].trim().to_string();
    Some((text, start + end_rel + close.len()))
}

fn parse_attr(attrs: &str, key: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len() && !matches!(bytes[i], b'=' | b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        let name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || !matches!(bytes[i], b'"' | b'\'') {
            continue;
        }
        let quote = bytes[i];
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let value = &attrs[val_start..i];
        i += 1;
        if name == key {
            return Some(value.to_string());
        }
    }
    None
}

fn parse_u32_auto(raw: &str) -> Result<u32, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        raw.parse::<u32>().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_architecture_registers_and_xi_include() {
        let root = r#"<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target version="1.0">
  <architecture>i386:x86-64</architecture>
  <osabi>GNU/Linux</osabi>
  <xi:include href="64bit-core.xml"/>
</target>"#;
        let core = r#"<feature name="org.gnu.gdb.i386.core">
  <reg name="rax" bitsize="64" type="int64" group="general"/>
  <reg name="rsp" bitsize="64" type="data_ptr" group="general"/>
  <reg name="rip" bitsize="64" type="code_ptr" group="general"/>
  <reg name="xmm0" bitsize="128" regnum="40" type="vec128" group="vector"/>
</feature>"#;

        let desc = TargetDescription::parse_with_includes(root, |href| {
            Ok(if href == "64bit-core.xml" {
                Some(core.to_string())
            } else {
                None
            })
        })
        .unwrap();

        assert_eq!(desc.architecture.as_deref(), Some("i386:x86-64"));
        assert_eq!(desc.osabi.as_deref(), Some("GNU/Linux"));
        assert!(!desc.is_big_endian());
        assert_eq!(desc.registers.len(), 4);
        assert_eq!(desc.pc_register().unwrap().name, "rip");
        assert_eq!(desc.sp_register().unwrap().name, "rsp");
        assert_eq!(desc.registers[3].regnum, 40);
        assert_eq!(desc.registers[3].offset, 24);
        assert_eq!(desc.registers[3].byte_size, 16);
        assert_eq!(desc.packed_byte_len(), 40);
    }

    #[test]
    fn rejects_circular_xi_include() {
        let root = r#"<target><xi:include href="a.xml"/></target>"#;
        let err = TargetDescription::parse_with_includes(root, |href| {
            if href == "a.xml" {
                Ok(Some(
                    r#"<feature><xi:include href="a.xml"/></feature>"#.to_string(),
                ))
            } else {
                Ok(None)
            }
        })
        .unwrap_err();
        assert!(err.contains("circular"), "{err}");
    }
}

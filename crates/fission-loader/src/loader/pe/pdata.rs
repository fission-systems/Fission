use super::*;

const UNW_FLAG_CHAININFO: u8 = 0x4;

/// If the `UNWIND_INFO` at `unwind_rva` carries `UNW_FLAG_CHAININFO`, return
/// its chained `RUNTIME_FUNCTION` `(begin_rva, end_rva, unwind_rva)`.
fn chained_runtime_function(
    loader: &PeLoaderImpl<'_>,
    unwind_rva: u32,
    image_base: u64,
) -> Option<(u32, u32, u32)> {
    let offset = loader.rva_to_file_offset(unwind_rva & !1, image_base)? as usize;
    let first = *loader.data.get(offset)?;
    // Version in bits 0-2, flags in bits 3-7.
    if (first >> 3) & UNW_FLAG_CHAININFO == 0 {
        return None;
    }
    let code_count = *loader.data.get(offset + 2)? as usize;
    // UNWIND_CODE array is padded to an even count of 2-byte entries.
    let padded_codes = code_count + (code_count & 1);
    let rf_offset = offset + 4 + padded_codes * 2;
    let bytes = loader.data.get(rf_offset..rf_offset + 12)?;
    let begin_rva = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let end_rva = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    let next_unwind_rva = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
    Some((begin_rva, end_rva, next_unwind_rva))
}

/// `UNW_FLAG_CHAININFO` in the flags of the `UNWIND_INFO` at `unwind_rva`.
fn unwind_info_is_chained(loader: &PeLoaderImpl<'_>, unwind_rva: u32, image_base: u64) -> bool {
    loader
        .rva_to_file_offset(unwind_rva, image_base)
        .and_then(|offset| loader.data.get(offset as usize))
        // Version in bits 0-2, flags in bits 3-7.
        .is_some_and(|first| (first >> 3) & UNW_FLAG_CHAININFO != 0)
}

/// Follow `UNW_FLAG_CHAININFO` links back to the root `RUNTIME_FUNCTION`'s
/// `BeginAddress` RVA, bounding hops to avoid cycles in malformed input.
fn chained_root_begin_rva(
    loader: &PeLoaderImpl<'_>,
    unwind_rva: u32,
    image_base: u64,
) -> Option<u32> {
    let mut current_unwind = unwind_rva;
    let mut root_begin = None;
    for _ in 0..32 {
        let Some((begin, end, next_unwind)) =
            chained_runtime_function(loader, current_unwind, image_base)
        else {
            return root_begin;
        };
        if begin == 0 || begin >= end {
            return None;
        }
        root_begin = Some(begin);
        if next_unwind == 0 || (next_unwind & !1) == (current_unwind & !1) {
            return root_begin;
        }
        current_unwind = next_unwind;
    }
    None
}

fn parse_pdata_arm64(
    loader: &PeLoaderImpl<'_>,
    pdata_offset: u64,
    pdata_size: u32,
    image_base: u64,
) -> Vec<crate::loader::types::FunctionInfo> {
    let mut functions = Vec::new();
    let entry_count = (pdata_size / 8) as usize;

    for i in 0..entry_count {
        let entry_offset = pdata_offset + (i * 8) as u64;
        let Some(entry) = loader
            .data
            .get(entry_offset as usize..entry_offset as usize + 8)
        else {
            break;
        };
        let begin_rva = u32::from_le_bytes(entry[0..4].try_into().unwrap());
        let unwind_data = u32::from_le_bytes(entry[4..8].try_into().unwrap());
        if begin_rva == 0 {
            continue;
        }

        // Microsoft ARM64 PE `.pdata` (8-byte records):
        //   flag = unwind_data & 0x3
        //   0: extended `.xdata` record RVA (FunctionLength in bits 0..=17)
        //   1, 2: packed unwind data (FunctionLength in bits 2..=12)
        //   3: reserved
        let flag = unwind_data & 0x3;
        let func_size = match flag {
            0 => {
                let Some(xdata_off) = loader.rva_to_file_offset(unwind_data, image_base) else {
                    continue;
                };
                let Some(hdr) = loader.data.get(xdata_off as usize..xdata_off as usize + 4) else {
                    continue;
                };
                let header = u32::from_le_bytes(hdr.try_into().unwrap());
                u64::from(header & 0x3_ffff) * 4
            }
            1 | 2 => u64::from((unwind_data >> 2) & 0x7ff) * 4,
            _ => continue,
        };

        let func_addr = image_base + begin_rva as u64;
        functions.push(crate::loader::types::FunctionInfo {
            name: crate::loader::types::FunctionInfo::pdata_name(func_addr),
            address: func_addr,
            size: func_size,
            is_export: false,
            is_import: false,
            origin: Some("pe-pdata".to_string()),
            kind: Some("code".to_string()),
            source_section: Some(".pdata".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        });
    }

    functions
}

pub(super) fn parse_pdata(
    loader: &PeLoaderImpl<'_>,
    pdata_rva: u32,
    pdata_size: u32,
    image_base: u64,
) -> Result<Vec<crate::loader::types::FunctionInfo>> {
    let mut functions = Vec::new();
    let mut chained_fragments: Vec<(u32, u32, u32)> = Vec::new();
    let mut index_by_begin_rva: std::collections::HashMap<u32, usize> =
        std::collections::HashMap::new();

    let pdata_offset = match loader.rva_to_file_offset(pdata_rva, image_base) {
        Some(off) => off,
        None => return Ok(functions),
    };

    if loader.language_id.starts_with("AARCH64") {
        return Ok(parse_pdata_arm64(
            loader,
            pdata_offset,
            pdata_size,
            image_base,
        ));
    }

    let entry_count = (pdata_size / 12) as usize;

    for i in 0..entry_count {
        let entry_offset = pdata_offset + (i * 12) as u64;

        if entry_offset + 12 > loader.data.len() as u64 {
            break;
        }

        let begin_rva = u32::from_le_bytes([
            loader.data[entry_offset as usize],
            loader.data[(entry_offset + 1) as usize],
            loader.data[(entry_offset + 2) as usize],
            loader.data[(entry_offset + 3) as usize],
        ]);

        let end_rva = u32::from_le_bytes([
            loader.data[(entry_offset + 4) as usize],
            loader.data[(entry_offset + 5) as usize],
            loader.data[(entry_offset + 6) as usize],
            loader.data[(entry_offset + 7) as usize],
        ]);

        if begin_rva == 0 || begin_rva >= end_rva {
            continue;
        }

        // A RUNTIME_FUNCTION whose unwind info is chained describes a fragment
        // of another function (a cold or split block), not a function of its
        // own: registering it plants a phantom entry inside its parent. Record
        // it so contiguous fragments still extend their root function's extent.
        let unwind_rva = u32::from_le_bytes([
            loader.data[(entry_offset + 8) as usize],
            loader.data[(entry_offset + 9) as usize],
            loader.data[(entry_offset + 10) as usize],
            loader.data[(entry_offset + 11) as usize],
        ]);
        if unwind_info_is_chained(loader, unwind_rva & !1, image_base) {
            if let Some(root_begin) = chained_root_begin_rva(loader, unwind_rva, image_base) {
                chained_fragments.push((root_begin, begin_rva, end_rva));
            }
            continue;
        }

        // The Windows unwinder reads `UnwindData` out of the image, so every
        // entry a working x64 binary carries points at bytes it maps. An
        // entry whose unwind info lies outside the image is padding or an
        // anti-analysis decoy: its bounds name no function, and registering
        // it splits the real code into phantom functions.
        if loader
            .rva_to_file_offset(unwind_rva & !1, image_base)
            .is_none()
        {
            continue;
        }

        let func_addr = image_base + begin_rva as u64;
        let func_size = (end_rva - begin_rva) as u64;

        index_by_begin_rva
            .entry(begin_rva)
            .or_insert(functions.len());
        functions.push(crate::loader::types::FunctionInfo {
            name: crate::loader::types::FunctionInfo::pdata_name(func_addr),
            address: func_addr,
            size: func_size,
            is_export: false,
            is_import: false,
            origin: Some("pe-pdata".to_string()),
            kind: Some("code".to_string()),
            source_section: Some(".pdata".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        });
    }

    // Merge contiguous chained fragments into their root function's extent.
    // Repeat until fixed point so fragments listed out of order (or chained
    // through multiple hops) extend seamlessly without bridging unrelated code.
    if !chained_fragments.is_empty() {
        chained_fragments.sort_unstable_by_key(|&(root, begin, end)| (root, begin, end));
        let mut changed = true;
        while changed {
            changed = false;
            for &(root_begin, frag_begin, frag_end) in &chained_fragments {
                let Some(&idx) = index_by_begin_rva.get(&root_begin) else {
                    continue;
                };
                let func = &mut functions[idx];
                let root_end = root_begin.saturating_add(func.size as u32);
                if frag_begin == root_end && frag_end > root_end {
                    func.size = (frag_end - root_begin) as u64;
                    changed = true;
                }
            }
        }
    }

    Ok(functions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::types::SectionInfo;

    const IMAGE_BASE: u64 = 0x40_0000;

    /// `.pdata` at RVA 0x1000 with two entries; `UNWIND_INFO` for them at
    /// RVA 0x1100 and 0x1108. The second entry's info carries `flags`.
    fn pdata_with_second_entry_flags(flags: u8) -> Vec<u8> {
        let mut data = vec![0u8; 0x200];
        let entry = |data: &mut Vec<u8>, at: usize, begin: u32, end: u32, unwind: u32| {
            data[at..at + 4].copy_from_slice(&begin.to_le_bytes());
            data[at + 4..at + 8].copy_from_slice(&end.to_le_bytes());
            data[at + 8..at + 12].copy_from_slice(&unwind.to_le_bytes());
        };
        entry(&mut data, 0, 0x2000, 0x2040, 0x1100);
        entry(&mut data, 12, 0x2040, 0x2060, 0x1108);
        data[0x100] = 1; // version 1, no flags
        data[0x108] = 1 | (flags << 3);
        data
    }

    fn discovered(flags: u8) -> Vec<u64> {
        let data = pdata_with_second_entry_flags(flags);
        let sections = [SectionInfo {
            name: ".pdata".to_string(),
            virtual_address: IMAGE_BASE + 0x1000,
            virtual_size: 0x200,
            file_offset: 0,
            file_size: 0x200,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        }];
        let loader = PeLoaderImpl {
            data: &data,
            sections: &sections,
            is_64bit: true,
            language_id: "x86:LE:64:default".to_string(),
        };
        parse_pdata(&loader, 0x1000, 24, IMAGE_BASE)
            .unwrap()
            .into_iter()
            .map(|function| function.address)
            .collect()
    }

    #[test]
    fn an_unchained_entry_is_a_function() {
        assert_eq!(
            discovered(0),
            vec![IMAGE_BASE + 0x2000, IMAGE_BASE + 0x2040]
        );
    }

    #[test]
    fn an_entry_whose_unwind_info_is_outside_the_image_is_not_a_function() {
        let mut data = pdata_with_second_entry_flags(0);
        // Second entry: UnwindData far past the end of the image.
        data[12 + 8..12 + 12].copy_from_slice(&0x8019_bbf0u32.to_le_bytes());
        let sections = [crate::loader::types::SectionInfo {
            name: ".pdata".to_string(),
            virtual_address: IMAGE_BASE + 0x1000,
            virtual_size: 0x200,
            file_offset: 0,
            file_size: 0x200,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        }];
        let loader = PeLoaderImpl {
            data: &data,
            sections: &sections,
            is_64bit: true,
            language_id: "x86:LE:64:default".to_string(),
        };
        let found: Vec<u64> = parse_pdata(&loader, 0x1000, 24, IMAGE_BASE)
            .unwrap()
            .into_iter()
            .map(|function| function.address)
            .collect();
        assert_eq!(found, vec![IMAGE_BASE + 0x2000]);
    }

    #[test]
    fn a_chained_unwind_entry_is_a_fragment_not_a_function() {
        // UNW_FLAG_CHAININFO
        assert_eq!(discovered(0x4), vec![IMAGE_BASE + 0x2000]);
        // CHAININFO together with the handler flags is still chained.
        assert_eq!(discovered(0x4 | 0x1), vec![IMAGE_BASE + 0x2000]);
    }

    #[test]
    fn contiguous_chained_unwind_fragments_extend_root_function_extent() {
        let mut data = vec![0u8; 0x300];
        let write_rf = |data: &mut Vec<u8>, at: usize, begin: u32, end: u32, unwind: u32| {
            data[at..at + 4].copy_from_slice(&begin.to_le_bytes());
            data[at + 4..at + 8].copy_from_slice(&end.to_le_bytes());
            data[at + 8..at + 12].copy_from_slice(&unwind.to_le_bytes());
        };
        // Root entry [0x2000, 0x2040), chained frag1 [0x2040, 0x2070) (1 unwind
        // code, padded to 2), chained frag2 [0x2070, 0x2090) (chains through
        // frag1), and a non-contiguous chained frag3 [0x3000, 0x3020) that
        // must not stretch the root across unrelated code.
        write_rf(&mut data, 0, 0x2000, 0x2040, 0x1100);
        write_rf(&mut data, 12, 0x2070, 0x2090, 0x1130); // out of order on purpose
        write_rf(&mut data, 24, 0x2040, 0x2070, 0x1110);
        write_rf(&mut data, 36, 0x3000, 0x3020, 0x1150);

        // Root UNWIND_INFO at RVA 0x1100.
        data[0x100] = 1;
        // frag1 UNWIND_INFO at RVA 0x1110: flags=CHAININFO, code_count=1 -> padded=2 (4 bytes).
        data[0x110] = 1 | (0x4 << 3);
        data[0x112] = 1;
        write_rf(&mut data, 0x110 + 4 + 4, 0x2000, 0x2040, 0x1100);
        // frag2 UNWIND_INFO at RVA 0x1130: flags=CHAININFO, code_count=0 -> points to frag1.
        data[0x130] = 1 | (0x4 << 3);
        write_rf(&mut data, 0x130 + 4, 0x2040, 0x2070, 0x1110);
        // frag3 UNWIND_INFO at RVA 0x1150: non-contiguous, points to root.
        data[0x150] = 1 | (0x4 << 3);
        write_rf(&mut data, 0x150 + 4, 0x2000, 0x2040, 0x1100);

        let sections = [SectionInfo {
            name: ".pdata".to_string(),
            virtual_address: IMAGE_BASE + 0x1000,
            virtual_size: 0x300,
            file_offset: 0,
            file_size: 0x300,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        }];
        let loader = PeLoaderImpl {
            data: &data,
            sections: &sections,
            is_64bit: true,
            language_id: "x86:LE:64:default".to_string(),
        };
        let funcs = parse_pdata(&loader, 0x1000, 48, IMAGE_BASE).unwrap();
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].address, IMAGE_BASE + 0x2000);
        assert_eq!(funcs[0].size, 0x90);
    }

    #[test]
    fn arm64_pdata_reads_eight_byte_packed_and_xdata_entries() {
        let mut data = vec![0u8; 0x200];
        let write_entry = |buf: &mut Vec<u8>, at: usize, begin: u32, unwind: u32| {
            buf[at..at + 4].copy_from_slice(&begin.to_le_bytes());
            buf[at + 4..at + 8].copy_from_slice(&unwind.to_le_bytes());
        };
        // Entry 0: packed (flag=1), FunctionLength=16 instructions (64 bytes).
        write_entry(&mut data, 0, 0x2000, (16 << 2) | 1);
        // Entry 1: extended .xdata (flag=0) at RVA 0x1100 with FunctionLength=24 (96 bytes).
        write_entry(&mut data, 8, 0x2040, 0x1100);
        data[0x100..0x104].copy_from_slice(&24u32.to_le_bytes());
        // Entry 2: extended .xdata outside the image (skipped).
        write_entry(&mut data, 16, 0x20a0, 0x9000);
        // Entry 3: reserved flag=3 (skipped).
        write_entry(&mut data, 24, 0x20c0, (8 << 2) | 3);

        let sections = [SectionInfo {
            name: ".pdata".to_string(),
            virtual_address: IMAGE_BASE + 0x1000,
            virtual_size: 0x200,
            file_offset: 0,
            file_size: 0x200,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        }];
        let loader = PeLoaderImpl {
            data: &data,
            sections: &sections,
            is_64bit: true,
            language_id: "AARCH64:LE:64:v8A".to_string(),
        };
        let found: Vec<(u64, u64)> = parse_pdata(&loader, 0x1000, 32, IMAGE_BASE)
            .unwrap()
            .into_iter()
            .map(|f| (f.address, f.size))
            .collect();
        assert_eq!(
            found,
            vec![(IMAGE_BASE + 0x2000, 64), (IMAGE_BASE + 0x2040, 96)]
        );
    }
}

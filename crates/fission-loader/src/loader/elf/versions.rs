use super::symbols::{entry_offset, symbol_name_32, symbol_string_table_32};
use super::*;

pub(super) fn parse_gnu_versions_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    endian: Endian,
) -> HashMap<u32, String> {
    let reader = ByteReader::new(full_data, endian);
    let mut ver_names = HashMap::new();

    // 1. Parse SHT_GNU_verdef
    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6ffffffd) {
        let Some(strtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab_data) =
            section_bytes(full_data, strtab_shdr.sh_offset, strtab_shdr.sh_size)
        else {
            continue;
        };

        let mut offset = shdr.sh_offset as usize;
        let Some(end) = offset.checked_add(shdr.sh_size as usize) else {
            continue;
        };

        while offset + 20 <= end {
            let Ok(vd_version) = reader.u16(offset) else {
                break;
            };
            if vd_version == 0 {
                break;
            }
            let Ok(vd_ndx) = reader.u16(offset + 4) else {
                break;
            };
            let Ok(vd_aux) = reader.u32(offset + 12) else {
                break;
            };
            let Ok(vd_next) = reader.u32(offset + 16) else {
                break;
            };

            let aux_offset = offset + vd_aux as usize;
            if aux_offset + 8 <= full_data.len() {
                let Ok(vda_name) = reader.u32(aux_offset) else {
                    break;
                };
                let ver_name = extract_cstring(strtab_data, vda_name as usize);
                if !ver_name.is_empty() {
                    ver_names.insert(vd_ndx as u32, ver_name);
                }
            }

            if vd_next == 0 {
                break;
            }
            offset += vd_next as usize;
        }
    }

    // 2. Parse SHT_GNU_verneed
    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6ffffffe) {
        let Some(strtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab_data) =
            section_bytes(full_data, strtab_shdr.sh_offset, strtab_shdr.sh_size)
        else {
            continue;
        };

        let mut offset = shdr.sh_offset as usize;
        let Some(end) = offset.checked_add(shdr.sh_size as usize) else {
            continue;
        };

        while offset + 16 <= end {
            let Ok(vn_version) = reader.u16(offset) else {
                break;
            };
            if vn_version == 0 {
                break;
            }
            let Ok(vn_cnt) = reader.u16(offset + 2) else {
                break;
            };
            let Ok(vn_aux) = reader.u32(offset + 8) else {
                break;
            };
            let Ok(vn_next) = reader.u32(offset + 12) else {
                break;
            };

            let mut aux_offset = offset + vn_aux as usize;
            for _ in 0..vn_cnt {
                if aux_offset + 16 > full_data.len() {
                    break;
                }
                let Ok(vna_other) = reader.u16(aux_offset + 6) else {
                    break;
                };
                let Ok(vna_name) = reader.u32(aux_offset + 8) else {
                    break;
                };
                let Ok(vna_next) = reader.u32(aux_offset + 12) else {
                    break;
                };

                let ver_name = extract_cstring(strtab_data, vna_name as usize);
                if !ver_name.is_empty() {
                    ver_names.insert(vna_other as u32, ver_name);
                }

                if vna_next == 0 {
                    break;
                }
                aux_offset += vna_next as usize;
            }

            if vn_next == 0 {
                break;
            }
            offset += vn_next as usize;
        }
    }

    ver_names
}

pub(super) fn map_symbol_versions_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    endian: Endian,
    ver_names: &HashMap<u32, String>,
) -> (HashMap<u64, String>, HashMap<String, String>) {
    let reader = ByteReader::new(full_data, endian);
    let mut symbol_versions = HashMap::new();
    let mut symbol_version_names = HashMap::new();

    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6fffffff) {
        let Some(symtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let strtab = symbol_string_table_64(full_data, shdrs, symtab_shdr);

        let versym_offset = shdr.sh_offset as usize;
        let versym_count = (shdr.sh_size as usize) / 2;

        let symtab_offset = symtab_shdr.sh_offset as usize;
        let symtab_entry_size = if symtab_shdr.sh_entsize > 0 {
            symtab_shdr.sh_entsize as usize
        } else {
            Elf64Sym::SIZE
        };
        let symtab_count = (symtab_shdr.sh_size as usize) / symtab_entry_size;

        let count = versym_count.min(symtab_count);
        for idx in 0..count {
            let Ok(ver_idx) = reader.u16(versym_offset.saturating_add(idx * 2)) else {
                break;
            };
            let clean_ver_idx = (ver_idx & 0x7FFF) as u32;

            if clean_ver_idx >= 2 {
                if let Some(ver_name) = ver_names.get(&clean_ver_idx) {
                    let sym_offset =
                        entry_offset(full_data.len(), symtab_offset, idx, symtab_entry_size);
                    if let Some(sym_offset) = sym_offset {
                        if let Ok(sym_val) = reader.u64(sym_offset + 8) {
                            if sym_val != 0 {
                                symbol_versions.insert(sym_val, ver_name.clone());
                            }
                        }
                    }
                    if let Some(strtab_data) = strtab {
                        if let Some(name) =
                            symbol_name_64(full_data, symtab_shdr, strtab_data, idx, endian)
                        {
                            let is_default = (ver_idx & 0x8000) == 0;
                            let bare = name.split('@').next().unwrap_or(&name).to_string();
                            symbol_version_names.insert(name.clone(), ver_name.clone());
                            symbol_version_names
                                .insert(format!("{bare}@{ver_name}"), ver_name.clone());
                            symbol_version_names
                                .insert(format!("{bare}@@{ver_name}"), ver_name.clone());
                            if is_default || !symbol_version_names.contains_key(&bare) {
                                symbol_version_names.insert(bare, ver_name.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    (symbol_versions, symbol_version_names)
}

pub(super) fn parse_gnu_versions_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    endian: Endian,
) -> HashMap<u32, String> {
    let reader = ByteReader::new(full_data, endian);
    let mut ver_names = HashMap::new();

    // 1. Parse SHT_GNU_verdef
    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6ffffffd) {
        let Some(strtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab_data) =
            section_bytes(full_data, strtab_shdr.sh_offset, strtab_shdr.sh_size)
        else {
            continue;
        };

        let mut offset = shdr.sh_offset as usize;
        let Some(end) = offset.checked_add(shdr.sh_size as usize) else {
            continue;
        };

        while offset + 20 <= end {
            let Ok(vd_version) = reader.u16(offset) else {
                break;
            };
            if vd_version == 0 {
                break;
            }
            let Ok(vd_ndx) = reader.u16(offset + 4) else {
                break;
            };
            let Ok(vd_aux) = reader.u32(offset + 12) else {
                break;
            };
            let Ok(vd_next) = reader.u32(offset + 16) else {
                break;
            };

            let aux_offset = offset + vd_aux as usize;
            if aux_offset + 8 <= full_data.len() {
                let Ok(vda_name) = reader.u32(aux_offset) else {
                    break;
                };
                let ver_name = extract_cstring(strtab_data, vda_name as usize);
                if !ver_name.is_empty() {
                    ver_names.insert(vd_ndx as u32, ver_name);
                }
            }

            if vd_next == 0 {
                break;
            }
            offset += vd_next as usize;
        }
    }

    // 2. Parse SHT_GNU_verneed
    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6ffffffe) {
        let Some(strtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab_data) =
            section_bytes(full_data, strtab_shdr.sh_offset, strtab_shdr.sh_size)
        else {
            continue;
        };

        let mut offset = shdr.sh_offset as usize;
        let Some(end) = offset.checked_add(shdr.sh_size as usize) else {
            continue;
        };

        while offset + 16 <= end {
            let Ok(vn_version) = reader.u16(offset) else {
                break;
            };
            if vn_version == 0 {
                break;
            }
            let Ok(vn_cnt) = reader.u16(offset + 2) else {
                break;
            };
            let Ok(vn_aux) = reader.u32(offset + 8) else {
                break;
            };
            let Ok(vn_next) = reader.u32(offset + 12) else {
                break;
            };

            let mut aux_offset = offset + vn_aux as usize;
            for _ in 0..vn_cnt {
                if aux_offset + 16 > full_data.len() {
                    break;
                }
                let Ok(vna_other) = reader.u16(aux_offset + 6) else {
                    break;
                };
                let Ok(vna_name) = reader.u32(aux_offset + 8) else {
                    break;
                };
                let Ok(vna_next) = reader.u32(aux_offset + 12) else {
                    break;
                };

                let ver_name = extract_cstring(strtab_data, vna_name as usize);
                if !ver_name.is_empty() {
                    ver_names.insert(vna_other as u32, ver_name);
                }

                if vna_next == 0 {
                    break;
                }
                aux_offset += vna_next as usize;
            }

            if vn_next == 0 {
                break;
            }
            offset += vn_next as usize;
        }
    }

    ver_names
}

pub(super) fn map_symbol_versions_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    endian: Endian,
    ver_names: &HashMap<u32, String>,
) -> (HashMap<u64, String>, HashMap<String, String>) {
    let reader = ByteReader::new(full_data, endian);
    let mut symbol_versions = HashMap::new();
    let mut symbol_version_names = HashMap::new();

    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6fffffff) {
        let Some(symtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let strtab = symbol_string_table_32(full_data, shdrs, symtab_shdr);

        let versym_offset = shdr.sh_offset as usize;
        let versym_count = (shdr.sh_size as usize) / 2;

        let symtab_offset = symtab_shdr.sh_offset as usize;
        let symtab_entry_size = if symtab_shdr.sh_entsize > 0 {
            symtab_shdr.sh_entsize as usize
        } else {
            Elf32Sym::SIZE
        };
        let symtab_count = (symtab_shdr.sh_size as usize) / symtab_entry_size;

        let count = versym_count.min(symtab_count);
        for idx in 0..count {
            let Ok(ver_idx) = reader.u16(versym_offset.saturating_add(idx * 2)) else {
                break;
            };
            let clean_ver_idx = (ver_idx & 0x7FFF) as u32;

            if clean_ver_idx >= 2 {
                if let Some(ver_name) = ver_names.get(&clean_ver_idx) {
                    let sym_offset =
                        entry_offset(full_data.len(), symtab_offset, idx, symtab_entry_size);
                    if let Some(sym_offset) = sym_offset {
                        if let Ok(sym_val) = reader.u32(sym_offset + 4) {
                            if sym_val != 0 {
                                symbol_versions.insert(sym_val as u64, ver_name.clone());
                            }
                        }
                    }
                    if let Some(strtab_data) = strtab {
                        if let Some(name) =
                            symbol_name_32(full_data, symtab_shdr, strtab_data, idx, endian)
                        {
                            let is_default = (ver_idx & 0x8000) == 0;
                            let bare = name.split('@').next().unwrap_or(&name).to_string();
                            symbol_version_names.insert(name.clone(), ver_name.clone());
                            symbol_version_names
                                .insert(format!("{bare}@{ver_name}"), ver_name.clone());
                            symbol_version_names
                                .insert(format!("{bare}@@{ver_name}"), ver_name.clone());
                            if is_default || !symbol_version_names.contains_key(&bare) {
                                symbol_version_names.insert(bare, ver_name.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    (symbol_versions, symbol_version_names)
}

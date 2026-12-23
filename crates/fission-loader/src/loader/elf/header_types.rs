pub(super) fn generate_elf_header_types(
    is_64bit: bool,
    image_base: u64,
    phoff: u64,
    phnum: usize,
    shoff: u64,
    shnum: usize,
) -> (
    Vec<crate::loader::types::InferredTypeInfo>,
    std::collections::HashMap<u64, String>,
) {
    use crate::loader::types::{InferredFieldInfo, InferredTypeInfo};
    let mut types = Vec::new();
    // Struct layouts (below) are address-scoped and only surface via
    // explicit type-at-address lookups, so they're safe to generate
    // regardless of image_base. Symbol *names* used to be registered here
    // too, but that fed the constant-pointer-canonicalization pass and
    // caused unrelated computed addresses throughout the binary to render
    // as `&ELF_HEADER [+ offset]` -- see the comment at the first
    // (removed) `symbols.insert` call site below for details. This map is
    // kept only for call-site signature compatibility.
    let symbols = std::collections::HashMap::new();

    // 1. ELF Header
    let ehdr_name = if is_64bit { "Elf64_Ehdr" } else { "Elf32_Ehdr" };
    let ehdr_size = if is_64bit { 64 } else { 52 };
    let ehdr_fields = if is_64bit {
        vec![
            InferredFieldInfo {
                name: "e_ident".to_string(),
                type_name: "unsigned char[16]".to_string(),
                offset: 0,
                size: 16,
            },
            InferredFieldInfo {
                name: "e_type".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 16,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_machine".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 18,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_version".to_string(),
                type_name: "Elf64_Word".to_string(),
                offset: 20,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_entry".to_string(),
                type_name: "Elf64_Addr".to_string(),
                offset: 24,
                size: 8,
            },
            InferredFieldInfo {
                name: "e_phoff".to_string(),
                type_name: "Elf64_Off".to_string(),
                offset: 32,
                size: 8,
            },
            InferredFieldInfo {
                name: "e_shoff".to_string(),
                type_name: "Elf64_Off".to_string(),
                offset: 40,
                size: 8,
            },
            InferredFieldInfo {
                name: "e_flags".to_string(),
                type_name: "Elf64_Word".to_string(),
                offset: 48,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_ehsize".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 52,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_phentsize".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 54,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_phnum".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 56,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shentsize".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 58,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shnum".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 60,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shstrndx".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 62,
                size: 2,
            },
        ]
    } else {
        vec![
            InferredFieldInfo {
                name: "e_ident".to_string(),
                type_name: "unsigned char[16]".to_string(),
                offset: 0,
                size: 16,
            },
            InferredFieldInfo {
                name: "e_type".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 16,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_machine".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 18,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_version".to_string(),
                type_name: "Elf32_Word".to_string(),
                offset: 20,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_entry".to_string(),
                type_name: "Elf32_Addr".to_string(),
                offset: 24,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_phoff".to_string(),
                type_name: "Elf32_Off".to_string(),
                offset: 28,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_shoff".to_string(),
                type_name: "Elf32_Off".to_string(),
                offset: 32,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_flags".to_string(),
                type_name: "Elf32_Word".to_string(),
                offset: 36,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_ehsize".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 40,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_phentsize".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 42,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_phnum".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 44,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shentsize".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 46,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shnum".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 48,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shstrndx".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 50,
                size: 2,
            },
        ]
    };
    types.push(InferredTypeInfo {
        name: ehdr_name.to_string(),
        mangled_name: ehdr_name.to_string(),
        kind: "struct".to_string(),
        source: "elf_header".to_string(),
        fields: ehdr_fields,
        size: ehdr_size,
        metadata_address: image_base,
        vtables: Vec::new(),
        bases: Vec::new(),
    });
    // Deliberately not registered into `symbols`: this map feeds the
    // constant-pointer-canonicalization pass, which rewrites any raw
    // address constant into `&SYMBOL_NAME [+ offset]`. `image_base` is the
    // base every other address in the binary is naturally computed
    // relative to (e.g. ADRP-style page-then-offset address construction),
    // so registering a name here causes unrelated computed addresses --
    // most commonly a plain function pointer -- to render as
    // `&ELF_HEADER + <large offset>` instead of the real symbol they
    // actually point to. Genuine ELF-header self-introspection is rare
    // enough that this isn't worth the collateral damage; the struct type
    // above is still available for explicit type-at-address lookups.

    // 2. Program Headers
    if phoff != 0 && phnum > 0 {
        let phdr_name = if is_64bit { "Elf64_Phdr" } else { "Elf32_Phdr" };
        let phdr_size = if is_64bit { 56 } else { 32 };
        let phdr_fields = if is_64bit {
            vec![
                InferredFieldInfo {
                    name: "p_type".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 0,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_flags".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 4,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_offset".to_string(),
                    type_name: "Elf64_Off".to_string(),
                    offset: 8,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_vaddr".to_string(),
                    type_name: "Elf64_Addr".to_string(),
                    offset: 16,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_paddr".to_string(),
                    type_name: "Elf64_Addr".to_string(),
                    offset: 24,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_filesz".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 32,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_memsz".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 40,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_align".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 48,
                    size: 8,
                },
            ]
        } else {
            vec![
                InferredFieldInfo {
                    name: "p_type".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 0,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_offset".to_string(),
                    type_name: "Elf32_Off".to_string(),
                    offset: 4,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_vaddr".to_string(),
                    type_name: "Elf32_Addr".to_string(),
                    offset: 8,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_paddr".to_string(),
                    type_name: "Elf32_Addr".to_string(),
                    offset: 12,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_filesz".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 16,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_memsz".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 20,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_flags".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 24,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_align".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 28,
                    size: 4,
                },
            ]
        };
        if let Some(phdr_va) = image_base.checked_add(phoff) {
            types.push(InferredTypeInfo {
                name: phdr_name.to_string(),
                mangled_name: phdr_name.to_string(),
                kind: "struct".to_string(),
                source: "elf_header".to_string(),
                fields: phdr_fields,
                size: u32::try_from((phdr_size as usize).saturating_mul(phnum)).unwrap_or(u32::MAX),
                metadata_address: phdr_va,
                vtables: Vec::new(),
                bases: Vec::new(),
            });
        }
    }

    // 3. Section Headers
    if shoff != 0 && shnum > 0 {
        let shdr_name = if is_64bit { "Elf64_Shdr" } else { "Elf32_Shdr" };
        let shdr_size = if is_64bit { 64 } else { 40 };
        let shdr_fields = if is_64bit {
            vec![
                InferredFieldInfo {
                    name: "sh_name".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 0,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_type".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 4,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_flags".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 8,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_addr".to_string(),
                    type_name: "Elf64_Addr".to_string(),
                    offset: 16,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_offset".to_string(),
                    type_name: "Elf64_Off".to_string(),
                    offset: 24,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_size".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 32,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_link".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 40,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_info".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 44,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_addralign".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 48,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_entsize".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 56,
                    size: 8,
                },
            ]
        } else {
            vec![
                InferredFieldInfo {
                    name: "sh_name".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 0,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_type".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 4,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_flags".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 8,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_addr".to_string(),
                    type_name: "Elf32_Addr".to_string(),
                    offset: 12,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_offset".to_string(),
                    type_name: "Elf32_Off".to_string(),
                    offset: 16,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_size".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 20,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_link".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 24,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_info".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 28,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_addralign".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 32,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_entsize".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 36,
                    size: 4,
                },
            ]
        };
        if let Some(shdr_va) = image_base.checked_add(shoff) {
            types.push(InferredTypeInfo {
                name: shdr_name.to_string(),
                mangled_name: shdr_name.to_string(),
                kind: "struct".to_string(),
                source: "elf_header".to_string(),
                fields: shdr_fields,
                size: u32::try_from((shdr_size as usize).saturating_mul(shnum)).unwrap_or(u32::MAX),
                metadata_address: shdr_va,
                vtables: Vec::new(),
                bases: Vec::new(),
            });
        }
    }

    (types, symbols)
}

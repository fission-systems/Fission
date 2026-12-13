use crate::cli::args::OneShotArgs;
use crate::cli::oneshot::function_select::{
    non_executable_address, select_batch_functions, select_explicit_functions,
    select_function_by_address, select_requested_functions_from_addresses_file,
};
use fission_loader::loader::LoadedBinary;
use std::io;

pub(crate) fn collect_target_functions(
    cli: &OneShotArgs,
    binary: &LoadedBinary,
) -> io::Result<crate::cli::oneshot::function_select::BatchFunctionSelection> {
    if let Some(addr) = cli.address {
        let functions = select_function_by_address(binary, addr)
            .or_else(|| binary.function_at(addr))
            .map(|func| vec![func.clone()])
            .unwrap_or_default();
        let mut selection = select_explicit_functions(functions, cli.include_nonuser_functions);
        // The address asked for, not the function it resolved to: an address
        // in `.rodata` is not made code by a function record that covers it.
        selection.non_executable = non_executable_address(binary, addr).into_iter().collect();
        return Ok(selection);
    }

    if cli.decomp_all {
        if let Some(address_file) = &cli.addresses_file {
            // Swallowing the error here decompiled nothing, said nothing, and
            // exited zero: a file holding one bad line among good addresses
            // looked exactly like a binary with no functions.
            let requested = select_requested_functions_from_addresses_file(binary, address_file)
                .map_err(crate::cli::contract::mark_input_read_io_error)?;
            // The address each line asked for, as `--addr` checks it.
            let non_executable = requested
                .iter()
                .filter_map(|(address, _)| non_executable_address(binary, *address))
                .collect();
            let functions = requested.into_iter().map(|(_, func)| func).collect();
            let mut selection = select_explicit_functions(functions, cli.include_nonuser_functions);
            selection.non_executable = non_executable;
            return Ok(selection);
        }
        return Ok(select_batch_functions(
            binary,
            cli.include_nonuser_functions,
            cli.decomp_limit,
        ));
    }

    Ok(select_explicit_functions(
        vec![],
        cli.include_nonuser_functions,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};
    use std::path::PathBuf;

    #[test]
    fn missing_addresses_file_returns_not_found_error_without_exiting() {
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0; 16]))
            .format("ELF")
            .build()
            .expect("build test binary");
        let missing = std::env::temp_dir().join(format!(
            "fission-missing-addrs-{}-{}.txt",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_file(&missing);
        let cli = OneShotArgs {
            decomp_all: true,
            addresses_file: Some(PathBuf::from(&missing)),
            ..OneShotArgs::default()
        };

        let err = collect_target_functions(&cli, &binary).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// `--addr` and `--addresses-file` judge the address that was asked for,
    /// not the entry of a function whose recorded size happens to cover it.
    #[test]
    fn both_address_forms_check_the_requested_address_not_the_containing_entry() {
        use fission_loader::loader::{FunctionInfo, SectionInfo};
        let section = |name: &str, va: u64, executable: bool| SectionInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: executable,
            is_writable: false,
            is_readable: true,
        };
        // A function record in `.text` whose size runs on into `.rodata`.
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0; 0x100]))
            .format("ELF")
            .is_64bit(true)
            .add_section(section(".text", 0x1000, true))
            .add_section(section(".rodata", 0x1100, false))
            .add_function(FunctionInfo {
                name: "long_one".to_string(),
                address: 0x1000,
                size: 0x200,
                ..Default::default()
            })
            .build()
            .expect("build test binary");

        let by_addr = collect_target_functions(
            &OneShotArgs {
                address: Some(0x1180),
                ..OneShotArgs::default()
            },
            &binary,
        )
        .expect("select");
        assert_eq!(by_addr.functions[0].address, 0x1000);
        assert_eq!(by_addr.non_executable.len(), 1);
        assert_eq!(by_addr.non_executable[0].address, 0x1180);

        let file = std::env::temp_dir().join(format!(
            "fission-requested-addrs-{}-{}.txt",
            std::process::id(),
            line!()
        ));
        std::fs::write(&file, "0x1180\n").expect("write addresses");
        let by_file = collect_target_functions(
            &OneShotArgs {
                decomp_all: true,
                addresses_file: Some(file.clone()),
                ..OneShotArgs::default()
            },
            &binary,
        );
        let _ = std::fs::remove_file(&file);
        let by_file = by_file.expect("select");
        assert_eq!(by_file.functions[0].address, 0x1000);
        assert_eq!(by_file.non_executable, by_addr.non_executable);
    }
}

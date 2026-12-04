//! Lay a PE32 DLL out as an `FSNP` snapshot, without a Windows machine.
//!
//! ```text
//! mksnap DLL.dll OUT.snap ENTRY_RVA [--input-path 'C:\fuzz\in.bin']
//! ```
//! The snapshot enters `ENTRY_RVA` as a stdcall with one argument, the
//! address of the input path. It is the cold image the loader would build, not
//! a process that has run: `crates/fission-fuzz/testdata/src/build.sh` uses it
//! to make the test fixture's snapshot from the fixture's own DLL.
use fission_fuzz::winsnap::SnapBuilder;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dll, out, rva, rest @ ..] = args.as_slice() else {
        anyhow::bail!("usage: mksnap DLL OUT.snap ENTRY_RVA [--input-path PATH]");
    };
    let rva = fission_fuzz::parse_u64(rva)? as u32;
    let input_path = rest
        .windows(2)
        .find(|w| w[0] == "--input-path")
        .map_or("C:\\fuzz\\in.bin", |w| w[1].as_str());
    let name = std::path::Path::new(dll)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("TARGET.DLL")
        .to_ascii_uppercase();
    let bytes = SnapBuilder::from_pe32(&std::fs::read(dll)?, &name, "C:\\fuzz", rva, input_path)?
        .encode()?;
    std::fs::write(out, bytes)?;
    Ok(())
}

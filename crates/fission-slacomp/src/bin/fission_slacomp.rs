use std::process::ExitCode;

fn main() -> ExitCode {
    fission_slacomp::slacomp_main(std::env::args().collect())
}

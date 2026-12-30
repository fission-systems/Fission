//! Print the report of one model file as JSON.
//!
//! Run with: `cargo run -p fission-model --example inspect -- <file>`

use std::path::Path;
use std::process::ExitCode;

use fission_model::{Options, analyze_file};

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(path), None) = (arguments.next(), arguments.next()) else {
        eprintln!("usage: inspect <file>");
        return ExitCode::from(2);
    };
    let report = match analyze_file(Path::new(&path), &Options::default()) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("inspect: {error}");
            return ExitCode::FAILURE;
        }
    };
    match serde_json::to_string_pretty(&report) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("inspect: {error}");
            ExitCode::FAILURE
        }
    }
}

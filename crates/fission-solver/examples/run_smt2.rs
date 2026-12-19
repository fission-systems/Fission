//! Run SMT-LIB scripts the way a solver binary does: one response per
//! command that prints (`check-sat`, `get-model`, `get-value`, `get-info`,
//! `echo`), in script order.
//!
//! ```text
//! cargo run --release -p fission-solver --example run_smt2 -- FILE...
//! ```
//!
//! A script that reads from standard input is given as `-`. A script the
//! reader refuses prints one `(error "...")` line and exits with status 1.

use std::io::Read;

fn main() {
    let mut failed = false;
    for file in std::env::args().skip(1) {
        let text = if file == "-" {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .expect("read standard input");
            text
        } else {
            std::fs::read_to_string(&file).expect("read the script")
        };
        match fission_solver::smtlib::run_script(&text) {
            Ok(responses) => {
                for response in responses {
                    println!("{response}");
                }
            }
            Err(error) => {
                println!("(error \"{}\")", error.to_string().replace('"', "\"\""));
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

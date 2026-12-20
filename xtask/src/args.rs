//! Command-line words shared by the evidence, lifecycle and delivery commands:
//! `--name value` / `--name=value` options, switches and positional words.
//!
//! Argument errors are [`Usage`]: the caller prints the command's usage and
//! exits 2, apart from failures that happen while running.

use std::collections::BTreeMap;

/// A bad command line, as opposed to a failure of the command itself.
#[derive(Debug, PartialEq)]
pub struct Usage(pub String);

pub fn usage<T>(message: impl Into<String>) -> Result<T, Usage> {
    Err(Usage(message.into()))
}

#[derive(Debug)]
pub struct Args {
    pub options: BTreeMap<String, String>,
    pub positional: Vec<String>,
    pub switches: Vec<String>,
}

/// How one command-line word is read.
enum Word<'a> {
    Switch(&'a str),
    Valued(&'a str, Option<String>),
    Unknown,
    Positional,
}

fn classify<'a>(arg: &'a str, valued: &[&str], switches: &[&str]) -> Word<'a> {
    let (name, inline) = option_name(arg);
    if switches.contains(&name) && inline.is_none() {
        Word::Switch(name)
    } else if valued.contains(&name) {
        Word::Valued(name, inline)
    } else if arg.starts_with("--") {
        Word::Unknown
    } else {
        Word::Positional
    }
}

/// `--name=value` splits into the name and its inline value.
fn option_name(arg: &str) -> (&str, Option<String>) {
    match arg.split_once('=') {
        Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
        _ => (arg, None),
    }
}

/// Parses `args`; `valued` take a value, `switches` do not. Repeats and
/// unknown options are errors.
pub fn split_args(args: &[String], valued: &[&str], switches: &[&str]) -> Result<Args, Usage> {
    let mut parsed = Args {
        options: BTreeMap::new(),
        positional: Vec::new(),
        switches: Vec::new(),
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match classify(arg, valued, switches) {
            Word::Switch(name) => parsed.switches.push(name.to_string()),
            Word::Valued(name, inline) => {
                let value = inline.or_else(|| iter.next().cloned());
                let Some(value) = value else {
                    return usage(format!("{name} needs a value"));
                };
                parsed.set(name, value)?;
            }
            Word::Unknown => return usage(format!("unrecognized option {arg}")),
            Word::Positional => parsed.positional.push(arg.clone()),
        }
    }
    Ok(parsed)
}

impl Args {
    fn set(&mut self, name: &str, value: String) -> Result<(), Usage> {
        match self.options.insert(name.to_string(), value) {
            Some(_) => usage(format!("{name} given twice")),
            None => Ok(()),
        }
    }

    pub fn required(&self, name: &str) -> Result<&str, Usage> {
        match self.options.get(name) {
            Some(value) => Ok(value),
            None => usage(format!("{name} is required")),
        }
    }

    pub fn option(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    pub fn has(&self, switch: &str) -> bool {
        self.switches.iter().any(|s| s == switch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn option_parsing_is_strict() {
        let valued = ["--target", "--out"];
        let parsed = split_args(
            &strings(&["--target", "t", "--out=o", "word"]),
            &valued,
            &[],
        )
        .unwrap();
        assert_eq!(parsed.required("--target"), Ok("t"));
        assert_eq!(parsed.required("--out"), Ok("o"));
        assert_eq!(parsed.option("--out"), Some("o"));
        assert_eq!(parsed.positional, ["word"]);
        assert!(parsed.required("--binary").is_err());
        assert!(
            split_args(&strings(&["--target"]), &valued, &[]).is_err(),
            "no value"
        );
        assert!(split_args(&strings(&["--target", "a", "--target", "b"]), &valued, &[]).is_err());
        assert!(split_args(&strings(&["--nope"]), &valued, &[]).is_err());
        let switch = split_args(&strings(&["--all"]), &[], &["--all"]).unwrap();
        assert!(switch.has("--all"));
        assert!(split_args(&strings(&["--all=1"]), &[], &["--all"]).is_err());
    }

    #[test]
    fn positional_words_are_collected_in_order() {
        let parsed = split_args(&strings(&["a", "--out", "o", "b"]), &["--out"], &[]).unwrap();
        assert_eq!(parsed.positional, ["a", "b"]);
    }
}

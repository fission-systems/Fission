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

/// An option or switch a command declares, such as `Flag("--base")`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flag(pub &'static str);

#[derive(Debug)]
pub struct Args {
    pub options: BTreeMap<&'static str, String>,
    pub positional: Vec<String>,
    pub switches: Vec<&'static str>,
}

/// How one command-line word is read.
enum Word {
    Switch(Flag),
    Valued(Flag, Option<String>),
    Unknown,
    Positional,
}

fn find(flags: &[Flag], name: &str) -> Option<Flag> {
    flags.iter().copied().find(|flag| flag.0 == name)
}

fn classify(arg: &str, valued: &[Flag], switches: &[Flag]) -> Word {
    let (name, inline) = option_name(arg);
    if let Some(flag) = find(switches, name).filter(|_| inline.is_none()) {
        return Word::Switch(flag);
    }
    if let Some(flag) = find(valued, name) {
        return Word::Valued(flag, inline);
    }
    if arg.starts_with("--") {
        return Word::Unknown;
    }
    Word::Positional
}

/// `--name=value` splits into the name and its inline value.
fn option_name(arg: &str) -> (&str, Option<String>) {
    match arg.split_once('=') {
        Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
        _ => (arg, None),
    }
}

/// Parses `args`; `valued` take a value, `switches` do not. Repeats and
/// unknown options are errors. A lone `--` ends the options (argparse's
/// separator): every later word is positional.
pub fn split_args(args: &[String], valued: &[Flag], switches: &[Flag]) -> Result<Args, Usage> {
    let mut parsed = Args {
        options: BTreeMap::new(),
        positional: Vec::new(),
        switches: Vec::new(),
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            parsed.positional.extend(iter.by_ref().cloned());
            break;
        }
        match classify(arg, valued, switches) {
            Word::Switch(flag) => parsed.switches.push(flag.0),
            Word::Valued(flag, inline) => {
                let value = inline.or_else(|| iter.next().cloned());
                parsed.set(flag, value)?;
            }
            Word::Unknown => return usage(format!("unrecognized option {arg}")),
            Word::Positional => parsed.positional.push(arg.clone()),
        }
    }
    Ok(parsed)
}

impl Args {
    fn set(&mut self, flag: Flag, value: Option<String>) -> Result<(), Usage> {
        let Some(value) = value else {
            return usage(format!("{} needs a value", flag.0));
        };
        match self.options.insert(flag.0, value) {
            Some(_) => usage(format!("{} given twice", flag.0)),
            None => Ok(()),
        }
    }

    pub fn required(&self, flag: Flag) -> Result<&str, Usage> {
        match self.options.get(flag.0) {
            Some(value) => Ok(value),
            None => usage(format!("{} is required", flag.0)),
        }
    }

    pub fn option(&self, flag: Flag) -> Option<&str> {
        self.options.get(flag.0).map(String::as_str)
    }

    pub fn has(&self, flag: Flag) -> bool {
        self.switches.contains(&flag.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: Flag = Flag("--target");
    const OUT: Flag = Flag("--out");
    const ALL: Flag = Flag("--all");

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn parse(words: &[&str], valued: &[Flag], switches: &[Flag]) -> Result<Args, Usage> {
        split_args(&strings(words), valued, switches)
    }

    #[test]
    fn values_come_from_the_next_word_or_after_an_equals_sign() {
        let parsed = parse(&["--target", "t", "--out=o", "word"], &[TARGET, OUT], &[]).unwrap();
        let found = [parsed.option(TARGET), parsed.option(OUT)];
        assert_eq!(found, [Some("t"), Some("o")]);
        assert_eq!(parsed.positional, ["word"]);
    }

    #[test]
    fn a_double_dash_ends_the_options() {
        let parsed = parse(
            &["--out", "o", "--", "--report.json", "--", "x"],
            &[OUT],
            &[],
        )
        .unwrap();
        assert_eq!(parsed.option(OUT), Some("o"));
        assert_eq!(parsed.positional, ["--report.json", "--", "x"]);
        assert!(parse(&["--report.json"], &[OUT], &[]).is_err());
    }

    #[test]
    fn a_missing_option_is_an_error_only_when_required() {
        let parsed = parse(&["--out", "o"], &[TARGET, OUT], &[]).unwrap();
        assert_eq!(parsed.required(OUT), Ok("o"));
        assert!(parsed.required(TARGET).is_err());
        assert_eq!(parsed.option(TARGET), None);
    }

    #[test]
    fn bad_command_lines_are_usage_errors() {
        for bad in [
            &["--target"][..],
            &["--target", "a", "--target", "b"],
            &["--target=a", "--target", "b"],
            &["--nope"],
            &["--nope=1"],
        ] {
            assert!(parse(bad, &[TARGET, OUT], &[]).is_err(), "{bad:?}");
        }
        assert!(
            parse(&["--all=1"], &[], &[ALL]).is_err(),
            "a switch takes no value"
        );
    }

    #[test]
    fn switches_are_recorded() {
        let parsed = parse(&["--all"], &[], &[ALL]).unwrap();
        assert!(parsed.has(ALL));
        assert!(!parse(&[], &[], &[ALL]).unwrap().has(ALL));
    }

    #[test]
    fn positional_words_are_collected_in_order() {
        let parsed = parse(&["a", "--out", "o", "b"], &[OUT], &[]).unwrap();
        assert_eq!(parsed.positional, ["a", "b"]);
    }
}

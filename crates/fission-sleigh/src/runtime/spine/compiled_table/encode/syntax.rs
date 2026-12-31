//! A request and the decoder's printed form of it, read as one token stream.
//!
//! The encoder walks constructor display pieces over this stream, and checks
//! what the decoder printed against it. An operand is either a `{}` hole or
//! written out, so decoded text can be used as a request. This reads the
//! decoder's format only, not assembly in general.

use std::ops::Range;

use super::{Alias, Operand, Required};

#[derive(Debug, Clone, Copy)]
enum Token<'a> {
    Char(char),
    Hole(&'a Operand),
    /// Between the mnemonic and the operands.
    Boundary,
}

/// How the decoder's text agrees with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reading {
    /// Every number written in the request is printed as written.
    Exact,
    /// A number written in the request is printed as the same value in another
    /// form, such as `16` as `0x10`.
    Respelled,
}

#[derive(Debug)]
pub(super) struct Tokens<'a> {
    tokens: Vec<Token<'a>>,
    /// How many of `tokens` are the mnemonic.
    mnemonic: usize,
}

/// `text` as mnemonics compare. The decoder removes `^` and folds case there
/// and nowhere else: in the operands `^` and case tell instructions apart.
pub(super) fn normalized(text: &str) -> String {
    significant(text)
        .filter(|c| *c != '^')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The characters that carry meaning: all but spaces.
fn significant(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars().filter(|c| !c.is_whitespace())
}

/// `N` and what follows `}`, when `text` is the inside of `{N}` and the rest.
fn placeholder(text: &str) -> Option<(usize, &str)> {
    let (digits, rest) = text.split_once('}')?;
    let all_digits = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    all_digits
        .then(|| digits.parse().ok())
        .flatten()
        .map(|n| (n, rest))
}

fn continues_a_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

impl<'a> Tokens<'a> {
    /// The mnemonic's tokens, then the boundary when `syntax` has operands.
    fn start(mnemonic: &str, syntax: &str) -> Self {
        let mut tokens: Vec<Token<'a>> = normalized(mnemonic).chars().map(Token::Char).collect();
        let mnemonic = tokens.len();
        if significant(syntax).next().is_some() {
            tokens.push(Token::Boundary);
        }
        Self { tokens, mnemonic }
    }

    /// `None` when `{}` and `operands` do not pair up.
    pub(super) fn new(mnemonic: &str, syntax: &str, operands: &'a [Operand]) -> Option<Self> {
        let Self {
            mut tokens,
            mnemonic,
        } = Self::start(mnemonic, syntax);
        let mut operands = operands.iter();
        for (index, part) in syntax.split("{}").enumerate() {
            if index > 0 {
                tokens.push(Token::Hole(operands.next()?));
            }
            tokens.extend(significant(part).map(Token::Char));
        }
        operands
            .next()
            .is_none()
            .then_some(Self { tokens, mnemonic })
    }

    /// What `alias` prints for a request's `operands`. `None` unless every
    /// requirement holds and every operand is shown or required.
    pub(super) fn alias(alias: &Alias<'_>, operands: &'a [Operand]) -> Option<Self> {
        let mut seen = vec![false; operands.len()];
        for &(index, required) in alias.requires {
            let holds = match (required, operands.get(index)?) {
                (Required::Register(name), Operand::Register(found)) => name == found,
                (Required::Immediate(value), Operand::Immediate(found)) => value == *found,
                _ => false,
            };
            if !holds {
                return None;
            }
            seen[index] = true;
        }
        let Self {
            mut tokens,
            mnemonic,
        } = Self::start(alias.mnemonic, alias.syntax);
        let mut rest = alias.syntax;
        while let Some(open) = rest.find('{') {
            tokens.extend(significant(&rest[..open]).map(Token::Char));
            rest = &rest[open + 1..];
            match placeholder(rest) {
                Some((index, after)) => {
                    tokens.push(Token::Hole(operands.get(index)?));
                    seen[index] = true;
                    rest = after;
                }
                // A brace the display prints, as around a register list.
                None => tokens.push(Token::Char('{')),
            }
        }
        tokens.extend(significant(rest).map(Token::Char));
        seen.iter()
            .all(|&seen| seen)
            .then_some(Self { tokens, mnemonic })
    }

    pub(super) fn len(&self) -> usize {
        self.tokens.len()
    }

    /// The ordinal of the `{}` operand at `pos`.
    pub(super) fn hole(&self, pos: usize) -> Option<usize> {
        let is_hole = |token: &&Token<'_>| matches!(token, Token::Hole(_));
        self.tokens
            .get(pos)
            .filter(is_hole)
            .map(|_| self.tokens[..pos].iter().filter(is_hole).count())
    }

    fn name_continues_at(&self, pos: usize) -> bool {
        matches!(self.tokens.get(pos), Some(Token::Char(c)) if continues_a_name(*c))
    }

    /// Past the display's literal `text`. A register the display writes out may
    /// be a hole of the caller's.
    pub(super) fn literal(&self, mut pos: usize, text: &str) -> Option<usize> {
        let text: Vec<char> = if pos <= self.mnemonic {
            normalized(text).chars().collect()
        } else {
            significant(text).collect()
        };
        let mut index = 0;
        while index < text.len() {
            match self.tokens.get(pos)? {
                Token::Char(found) if *found == text[index] => index += 1,
                Token::Hole(Operand::Register(name)) => {
                    let name: Vec<char> = significant(name).collect();
                    let end = index + name.len();
                    let whole = !name.is_empty()
                        && text[index..].starts_with(&name)
                        && !text.get(end).is_some_and(|c| continues_a_name(*c))
                        && (index == 0 || !continues_a_name(text[index - 1]));
                    if !whole {
                        return None;
                    }
                    index = end;
                }
                _ => return None,
            }
            pos += 1;
        }
        Some(pos)
    }

    /// Past the gap between mnemonic and operands, which may be at the end.
    pub(super) fn boundary(&self, pos: usize) -> Option<usize> {
        match self.tokens.get(pos) {
            Some(Token::Boundary) => Some(pos + 1),
            None => Some(pos),
            Some(_) => None,
        }
    }

    /// Past the register `name`, as a hole or written out in full.
    pub(super) fn register(&self, pos: usize, name: &str) -> Option<usize> {
        if let Some(Token::Hole(operand)) = self.tokens.get(pos) {
            let same = matches!(operand, Operand::Register(r) if r == name);
            return same.then_some(pos + 1);
        }
        let end = self.literal(pos, name)?;
        (end > pos && !self.name_continues_at(end)).then_some(end)
    }

    /// The number at `pos`, as a hole or written out, and where it ends.
    pub(super) fn number(&self, pos: usize) -> Option<(usize, i128)> {
        match self.tokens.get(pos)? {
            Token::Hole(Operand::Immediate(value)) => Some((pos + 1, i128::from(*value))),
            Token::Hole(Operand::Address(address)) => Some((pos + 1, i128::from(*address))),
            Token::Char(_) if pos == 0 || !self.name_continues_at(pos - 1) => {
                self.written_number(pos)
            }
            _ => None,
        }
    }

    fn written_number(&self, pos: usize) -> Option<(usize, i128)> {
        let char_at = |at: usize| match self.tokens.get(at) {
            Some(Token::Char(c)) => Some(*c),
            _ => None,
        };
        let negative = char_at(pos) == Some('-');
        let mut end = pos + usize::from(negative);
        let mut radix = 10;
        if char_at(end) == Some('0') && matches!(char_at(end + 1), Some('x' | 'X')) {
            end += 2;
            radix = 16;
        }
        let start = end;
        let mut value: i128 = 0;
        while let Some(digit) = char_at(end).and_then(|c| c.to_digit(radix)) {
            value = value
                .checked_mul(i128::from(radix))?
                .checked_add(i128::from(digit))?;
            end += 1;
        }
        if end == start || self.name_continues_at(end) {
            return None;
        }
        let value = if negative { -value } else { value };
        // A number wider than the decoder's 64 bits would be truncated.
        let fits = (i128::from(i64::MIN)..=i128::from(u64::MAX)).contains(&value);
        fits.then_some((end, value))
    }

    /// Whether the decoder's text says the same thing, and how closely. A
    /// `{}` number is a value, compared modulo 2^64. A written one keeps its
    /// sign: `-0xd` can be a negation, which `0xfffffffffffffff3` is not.
    pub(super) fn reading(&self, mnemonic: &str, operands_text: &str) -> Option<Reading> {
        let mut printed: Vec<Token<'_>> = normalized(mnemonic).chars().map(Token::Char).collect();
        let mnemonic = printed.len();
        if significant(operands_text).next().is_some() {
            printed.push(Token::Boundary);
            printed.extend(significant(operands_text).map(Token::Char));
        }
        let printed = Tokens {
            tokens: printed,
            mnemonic,
        };
        let mut reading = Reading::Exact;
        let (mut at, mut in_text) = (0, 0);
        while at < self.len() && in_text < printed.len() {
            if let (Some((next, wanted)), Some((after, found))) =
                (self.number(at), printed.number(in_text))
            {
                if matches!(self.tokens[at], Token::Hole(_)) {
                    if wanted as u64 != found as u64 {
                        return None;
                    }
                } else {
                    if wanted != found || self.signed(at) != printed.signed(in_text) {
                        return None;
                    }
                    if !self.same_chars(at..next, &printed, in_text..after) {
                        reading = Reading::Respelled;
                    }
                }
                (at, in_text) = (next, after);
                continue;
            }
            match (self.tokens[at], printed.tokens[in_text]) {
                (Token::Boundary, Token::Boundary) => {}
                (Token::Char(a), Token::Char(b)) if a == b => {}
                (Token::Hole(Operand::Register(name)), Token::Char(_)) => {
                    let after = printed.register(in_text, name)?;
                    (at, in_text) = (at + 1, after);
                    continue;
                }
                _ => return None,
            }
            (at, in_text) = (at + 1, in_text + 1);
        }
        (at == self.len() && in_text == printed.len()).then_some(reading)
    }

    fn signed(&self, pos: usize) -> bool {
        matches!(self.tokens.get(pos), Some(Token::Char('-')))
    }

    fn same_chars(&self, range: Range<usize>, other: &Self, in_other: Range<usize>) -> bool {
        let (left, right) = (&self.tokens[range], &other.tokens[in_other]);
        left.len() == right.len()
            && left
                .iter()
                .zip(right)
                .all(|pair| matches!(pair, (Token::Char(a), Token::Char(b)) if a == b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Tokens<'_> {
        fn matches(&self, mnemonic: &str, operands_text: &str) -> bool {
            self.reading(mnemonic, operands_text).is_some()
        }
    }

    fn reg(name: &str) -> Operand {
        Operand::Register(name.into())
    }

    #[test]
    fn holes_and_written_operands_read_the_same() {
        let ops = [reg("t0"), Operand::Immediate(-16), reg("sp")];
        let holes = Tokens::new("ld", "{}, {}({})", &ops).unwrap();
        assert!(holes.matches("ld", "t0,-0x10(sp)"));
        assert!(!holes.matches("ld", "t0,0x10(sp)"));
        assert!(!holes.matches("lw", "t0,-0x10(sp)"));
        assert!(!holes.matches("ld", "t0,-0x10(sp),x"));
        assert!(!holes.matches("ld", "t0"));
        assert!(Tokens::new("ld", "t0, -16(sp)", &[])
            .unwrap()
            .matches("ld", "t0,-0x10(sp)"));
        assert!(Tokens::new("ld", "{}", &[]).is_none());
        assert!(Tokens::new("ld", "", &ops).is_none());
    }

    #[test]
    fn a_short_register_name_does_not_match_a_longer_one() {
        let tokens = Tokens::new("ret", "x10", &[]).unwrap();
        let start = tokens.boundary(3).unwrap();
        assert_eq!(tokens.register(start, "x1"), None);
        assert!(tokens.register(start, "x10").is_some());
        assert!(!tokens.matches("ret", "x1"));
    }

    #[test]
    fn an_unsigned_print_of_a_negative_number_is_the_same_number() {
        let ops = [Operand::Immediate(-8)];
        let tokens = Tokens::new("x", "{}", &ops).unwrap();
        assert!(tokens.matches("x", "0xfffffffffffffff8"));
        assert!(!tokens.matches("x", "0xfffffffffffffff0"));
        assert!(Tokens::new("x", "{}", &[Operand::Address(u64::MAX)])
            .unwrap()
            .matches("x", "-0x1"));
    }

    #[test]
    fn only_the_mnemonic_is_folded_as_the_decoder_folds_it() {
        let tokens = Tokens::new("LD^", "R14, {}^", &[Operand::Immediate(1)]).unwrap();
        assert!(tokens.matches("ld", "R14,0X1^"));
        assert!(!tokens.matches("ld", "r14,0x1^"));
        assert!(!tokens.matches("ld", "R14,0x1"));
    }

    #[test]
    fn a_written_sign_is_not_a_twos_complement() {
        // AMDGCN prints a negated 13 as `-0xd`, and the constant -13 as the
        // 64-bit number: different instructions.
        let tokens = Tokens::new("x", "-0xd", &[]).unwrap();
        assert!(tokens.matches("x", "-0xd"));
        assert!(tokens.matches("x", "-13"));
        assert!(!tokens.matches("x", "0xfffffffffffffff3"));
        assert!(!Tokens::new("x", "-0x0", &[]).unwrap().matches("x", "0x0"));
    }

    #[test]
    fn a_number_printed_in_another_form_is_told_apart() {
        let written = Tokens::new("li", "s1, 0", &[]).unwrap();
        assert_eq!(written.reading("li", "s1,0"), Some(Reading::Exact));
        assert_eq!(written.reading("li", "s1,0x0"), Some(Reading::Respelled));
        let ops = [Operand::Immediate(0)];
        let holes = Tokens::new("li", "s1, {}", &ops).unwrap();
        assert_eq!(holes.reading("li", "s1,0x0"), Some(Reading::Exact));
    }

    #[test]
    fn a_register_hole_matches_a_register_the_display_writes_out() {
        let ops = [reg("AL"), Operand::Immediate(5)];
        let tokens = Tokens::new("add", "{}, {}", &ops).unwrap();
        let start = tokens.boundary(3).unwrap();
        let comma = tokens.literal(start, "AL").unwrap();
        assert_eq!(tokens.literal(start, "A"), None);
        assert_eq!(tokens.literal(start, "BL"), None);
        let number = tokens.literal(comma, ", ").unwrap();
        assert_eq!(tokens.number(number), Some((tokens.len(), 5)));
    }

    #[test]
    fn a_brace_the_display_prints_is_not_a_placeholder() {
        let ops = [reg("sp"), reg("lr")];
        let alias = Alias {
            mnemonic: "push",
            syntax: "{0}!,{r4,{1}}",
            requires: &[],
        };
        let tokens = Tokens::alias(&alias, &ops).unwrap();
        assert!(tokens.matches("push", "sp!,{r4,lr}"));
        assert!(!tokens.matches("push", "sp!,{r4,r5}"));
        let out_of_range = Alias {
            syntax: "{0}, {2}",
            ..alias
        };
        assert!(Tokens::alias(&out_of_range, &ops).is_none());
    }

    #[test]
    fn digits_inside_a_name_are_not_a_number() {
        let tokens = Tokens::new("v", "x1, 1", &[]).unwrap();
        let x = tokens.boundary(1).unwrap();
        assert_eq!(tokens.number(x + 1), None);
        assert_eq!(tokens.number(x + 3), Some((tokens.len(), 1)));
    }
}

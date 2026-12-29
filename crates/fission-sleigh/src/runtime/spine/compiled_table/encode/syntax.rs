//! A request and the decoder's printed form of it, read as one token stream.
//!
//! The encoder walks constructor display pieces over this stream, and checks
//! what the decoder printed against it. An operand is either a `{}` hole or
//! written out, so decoded text can be used as a request. This reads the
//! decoder's format only, not assembly in general.

use super::Operand;

#[derive(Debug, Clone, Copy)]
enum Token<'a> {
    Char(char),
    Hole(&'a Operand),
    /// Between the mnemonic and the operands.
    Boundary,
}

#[derive(Debug)]
pub(super) struct Tokens<'a> {
    tokens: Vec<Token<'a>>,
}

/// `text` as the tokens compare it.
pub(super) fn normalized(text: &str) -> String {
    significant(text).collect()
}

/// The characters that carry meaning: no spaces, no `^`, ASCII case folded.
fn significant(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars()
        .filter(|c| !c.is_whitespace() && *c != '^')
        .map(|c| c.to_ascii_lowercase())
}

fn continues_a_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

impl<'a> Tokens<'a> {
    /// `None` when `{}` and `operands` do not pair up.
    pub(super) fn new(mnemonic: &str, syntax: &str, operands: &'a [Operand]) -> Option<Self> {
        let mut tokens: Vec<Token<'a>> = significant(mnemonic).map(Token::Char).collect();
        if significant(syntax).next().is_some() {
            tokens.push(Token::Boundary);
        }
        let mut operands = operands.iter();
        for (index, part) in syntax.split("{}").enumerate() {
            if index > 0 {
                tokens.push(Token::Hole(operands.next()?));
            }
            tokens.extend(significant(part).map(Token::Char));
        }
        operands.next().is_none().then_some(Self { tokens })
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
        let text: Vec<char> = significant(text).collect();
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
            let same = matches!(operand, Operand::Register(r) if r.eq_ignore_ascii_case(name));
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
        if char_at(end) == Some('0') && char_at(end + 1) == Some('x') {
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
        Some((end, if negative { -value } else { value }))
    }

    /// Whether the decoder's text says the same thing. Numbers are compared by
    /// value modulo 2^64.
    pub(super) fn matches(&self, mnemonic: &str, operands_text: &str) -> bool {
        let mut printed: Vec<Token<'_>> = significant(mnemonic).map(Token::Char).collect();
        if significant(operands_text).next().is_some() {
            printed.push(Token::Boundary);
            printed.extend(significant(operands_text).map(Token::Char));
        }
        let printed = Tokens { tokens: printed };
        let (mut at, mut in_text) = (0, 0);
        while at < self.len() && in_text < printed.len() {
            if let (Some((next, wanted)), Some((after, found))) =
                (self.number(at), printed.number(in_text))
            {
                if wanted as u64 != found as u64 {
                    return false;
                }
                (at, in_text) = (next, after);
                continue;
            }
            match (self.tokens[at], printed.tokens[in_text]) {
                (Token::Boundary, Token::Boundary) => {}
                (Token::Char(a), Token::Char(b)) if a == b => {}
                (Token::Hole(Operand::Register(name)), Token::Char(_)) => {
                    let Some(after) = printed.register(in_text, name) else {
                        return false;
                    };
                    (at, in_text) = (at + 1, after);
                    continue;
                }
                _ => return false,
            }
            (at, in_text) = (at + 1, in_text + 1);
        }
        at == self.len() && in_text == printed.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_register_hole_matches_a_register_the_display_writes_out() {
        let ops = [reg("al"), Operand::Immediate(5)];
        let tokens = Tokens::new("add", "{}, {}", &ops).unwrap();
        let start = tokens.boundary(3).unwrap();
        let comma = tokens.literal(start, "AL").unwrap();
        assert_eq!(tokens.literal(start, "A"), None);
        assert_eq!(tokens.literal(start, "BL"), None);
        let number = tokens.literal(comma, ", ").unwrap();
        assert_eq!(tokens.number(number), Some((tokens.len(), 5)));
    }

    #[test]
    fn digits_inside_a_name_are_not_a_number() {
        let tokens = Tokens::new("v", "x1, 1", &[]).unwrap();
        let x = tokens.boundary(1).unwrap();
        assert_eq!(tokens.number(x + 1), None);
        assert_eq!(tokens.number(x + 3), Some((tokens.len(), 1)));
    }
}

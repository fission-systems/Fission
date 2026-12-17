//! Line-oriented text to `.fpk`: the Rust counterpart of
//! `scripts/fpk_pack.py`, which the remaining Python packers still import
//! until they are ported.

#[cfg(test)]
use crate::fpk::FpkReader;
use crate::fpk::{BLOCK_TARGET_DEFAULT, CODEC_ZLIB, RecordKey, pack_keyed};

/// `name|return_type|param:type,...`, keyed by the text before the first `|`.
pub const KIND_PIPE_TEXT: u16 = 1;
/// One JSON object per line, keyed by its `"name"` member.
pub const KIND_JSON_LINES: u16 = 2;

/// The records of a text input, in file order.
///
/// Lines end at `\n`, `\r\n` or a lone `\r`, and the terminator is not kept:
/// `fpk_pack.py` reads the file in Python text mode, whose universal
/// newlines do the same. A line is then dropped when it is empty after
/// trimming whitespace or starts with `#`.
pub fn records_from_text(text: &str) -> Vec<String> {
    text.replace("\r\n", "\n")
        .split(['\n', '\r'])
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// Pack text records into an `.fpk`: zlib, 64 KiB blocks, keyed by `kind`,
/// equal keys kept in input order, and a key run free to span blocks.
///
/// Panics on a kind other than the two above, or on a `json-lines` record
/// that is not valid JSON.
pub fn pack_text(text: &str, kind: u16) -> Vec<u8> {
    let key = match kind {
        KIND_PIPE_TEXT => RecordKey::PipeField(0),
        KIND_JSON_LINES => RecordKey::JsonName,
        other => panic!("unknown text pack kind {other}"),
    };
    pack_keyed(
        &records_from_text(text),
        kind,
        CODEC_ZLIB,
        key,
        BLOCK_TARGET_DEFAULT,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_filter_matches_fpk_pack_py() {
        let text = "# c\n\n  \nb|1\r\na|2\rc|3\n#x\n";
        assert_eq!(
            records_from_text(text),
            vec!["b|1".to_string(), "a|2".to_string(), "c|3".to_string()]
        );
    }

    #[test]
    fn equal_keys_keep_input_order() {
        let img = pack_text("k|2\nk|1\na|0\n", KIND_PIPE_TEXT);
        let r = FpkReader::from_bytes(img).unwrap().read_all().unwrap();
        assert_eq!(r, vec!["a|0", "k|2", "k|1"]);
    }

    #[test]
    fn keys_sort_by_code_point() {
        let img = pack_text("é|1\nz|1\nA|1\n", KIND_PIPE_TEXT);
        let r = FpkReader::from_bytes(img).unwrap().read_all().unwrap();
        assert_eq!(r, vec!["A|1", "z|1", "é|1"]);
    }

    #[test]
    fn json_lines_are_keyed_by_name() {
        let img = pack_text(
            "{\"name\":\"b\"}\n{\"name\":\"a\",\"x\":1}\n{\"x\":2}\n",
            KIND_JSON_LINES,
        );
        let r = FpkReader::from_bytes(img).unwrap();
        assert_eq!(r.read_all().unwrap()[0], "{\"x\":2}"); // "" sorts first
        assert_eq!(r.block_keys(), vec![""]);
    }

    #[test]
    fn empty_input_is_a_valid_empty_pack() {
        let r = FpkReader::from_bytes(pack_text("# only\n", KIND_PIPE_TEXT)).unwrap();
        assert_eq!((r.record_count(), r.block_count()), (0, 0));
    }

    #[test]
    fn an_oversize_record_gets_its_own_block() {
        let big = format!("m|{}\n", "x".repeat(70 * 1024));
        let r =
            FpkReader::from_bytes(pack_text(&format!("a|1\n{big}z|1\n"), KIND_PIPE_TEXT)).unwrap();
        assert_eq!(r.block_keys(), vec!["a", "m", "z"]);
    }
}

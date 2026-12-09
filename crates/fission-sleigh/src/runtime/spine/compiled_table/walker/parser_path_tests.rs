//! Parser path display tests.
use super::*;

#[test]
fn the_parser_path_reads_as_before_and_is_found_under_later_context() {
    let path = SleighParserPath(vec![
        WalkFrame::Subtable("instruction".into()),
        WalkFrame::Operand(1),
        WalkFrame::Subtable("rm32".into()),
    ]);
    let err = anyhow::anyhow!("DecodeNoMatch in subtable rm32 at 0x1000")
        .context(path)
        .context("lifting 0x1000");
    assert!(
        err.downcast_ref::<SleighParserPath>().is_some(),
        "an enclosing bind must see the path a nested bind attached"
    );
    let debug = format!("{err:?}");
    assert!(
        debug.contains("sleigh parser path: subtable(instruction) -> operand(1) -> subtable(rm32)"),
        "{debug}"
    );
    assert_eq!(debug.matches("sleigh parser path:").count(), 1);
}

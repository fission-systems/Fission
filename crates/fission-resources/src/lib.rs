//! Resource files compiled into the binary ([ADR 0022]).
//!
//! The default pipeline needs these on every run, so they travel inside
//! `fission_cli` instead of beside it. Paths are relative to the bundle's
//! root and use `/`, e.g. `signatures/ordinals/ordinals.fpk`. A bundle on disk
//! (`--resource-root`, an installed bundle) still takes precedence; callers
//! resolve that first and come here for what it does not have.
//!
//! [ADR 0022]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md

include!(concat!(env!("OUT_DIR"), "/files.rs"));

/// The embedded file at `path`, if there is one.
#[must_use]
pub fn get(path: &str) -> Option<&'static [u8]> {
    entry(path).map(|(_, bytes)| bytes)
}

/// The embedded file at `path` with its `'static` name, if there is one.
#[must_use]
pub fn entry(path: &str) -> Option<(&'static str, &'static [u8])> {
    FILES
        .binary_search_by(|(name, _)| (*name).cmp(path))
        .ok()
        .map(|index| FILES[index])
}

/// Every embedded file under the directory `dir`, in path order, as
/// `(path, bytes)`. `dir` is given without a trailing `/`.
pub fn files_under(dir: &str) -> impl Iterator<Item = (&'static str, &'static [u8])> + '_ {
    let start = FILES.partition_point(|(name, _)| *name < dir);
    FILES[start..]
        .iter()
        .take_while(move |(name, _)| name.starts_with(dir))
        .filter(move |(name, _)| name.as_bytes().get(dir.len()) == Some(&b'/'))
        .copied()
}

/// Every embedded file, in path order.
#[must_use]
pub fn all() -> &'static [(&'static str, &'static [u8])] {
    FILES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_sorted_and_finds_what_it_holds() {
        assert!(FILES.len() > 30, "only {} files embedded", FILES.len());
        assert!(FILES.windows(2).all(|w| w[0].0 < w[1].0));
        for (name, bytes) in FILES {
            assert_eq!(get(name), Some(*bytes), "{name}");
        }
        assert_eq!(get("signatures/nope.fpk"), None);
    }

    #[test]
    fn files_under_lists_one_directory_level_and_below_only() {
        let golang: Vec<_> = files_under("signatures/typeinfo/golang")
            .map(|(name, _)| name)
            .collect();
        assert!(
            golang.iter().any(|n| n.ends_with("go1.22.0.fn.fpk")),
            "{golang:?}"
        );
        assert!(
            golang
                .iter()
                .all(|n| n.starts_with("signatures/typeinfo/golang/"))
        );
        // A sibling whose name merely starts with the same text is not inside.
        assert_eq!(files_under("signatures/typeinfo/gol").count(), 0);
    }
}

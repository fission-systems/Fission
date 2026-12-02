//! Differential tests against the crates `fission-util` replaces.

use sha2::Digest;

fn lcg_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 33) as u8
        })
        .collect()
}

#[test]
fn sha256_matches_sha2_crate() {
    for len in (0..300).chain([511, 512, 513, 1000, 4096, 65_537]) {
        let data = lcg_bytes(len as u64, len);
        let expected: [u8; 32] = sha2::Sha256::digest(&data).into();
        assert_eq!(fission_util::sha256::sha256(&data), expected, "len {len}");
        // Streaming in odd-sized pieces.
        let mut h = fission_util::sha256::Sha256::new();
        for piece in data.chunks(37) {
            h.update(piece);
        }
        assert_eq!(h.finalize(), expected, "streamed len {len}");
    }
}

// One test, because it mutates the process environment.
#[test]
fn dirs_match_dirs_crate() {
    use fission_util::dirs as ours;
    let check = |label: &str| {
        assert_eq!(ours::home_dir(), dirs::home_dir(), "home {label}");
        assert_eq!(ours::cache_dir(), dirs::cache_dir(), "cache {label}");
        assert_eq!(ours::config_dir(), dirs::config_dir(), "config {label}");
        assert_eq!(ours::data_dir(), dirs::data_dir(), "data {label}");
        assert_eq!(
            ours::data_local_dir(),
            dirs::data_local_dir(),
            "data_local {label}"
        );
    };
    check("as-is");
    if cfg!(unix) {
        let cases: &[&[(&str, Option<&str>)]] = &[
            &[("HOME", Some("/tmp/h"))],
            &[("HOME", Some(""))],
            &[("HOME", None)],
            &[
                ("HOME", Some("/tmp/h")),
                ("XDG_CACHE_HOME", Some("/x/cache")),
                ("XDG_CONFIG_HOME", Some("rel/config")),
                ("XDG_DATA_HOME", Some("")),
            ],
            &[
                ("HOME", Some("/tmp/h")),
                ("XDG_CACHE_HOME", None),
                ("XDG_CONFIG_HOME", Some("/x/config")),
                ("XDG_DATA_HOME", Some("/x/data")),
            ],
        ];
        let saved: Vec<_> = ["HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"]
            .iter()
            .map(|k| (*k, std::env::var_os(k)))
            .collect();
        for (i, case) in cases.iter().enumerate() {
            for (k, v) in *case {
                // SAFETY: this test binary's only env-touching test.
                unsafe {
                    match v {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
            check(&format!("case {i}"));
        }
        for (k, v) in saved {
            unsafe {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

#[test]
fn lru_matches_lru_crate() {
    use std::num::NonZeroUsize;
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    for cap in [1usize, 2, 5, 64] {
        let n = NonZeroUsize::new(cap).unwrap();
        let mut ours: fission_util::lru::LruCache<u16, u64> = fission_util::lru::LruCache::new(n);
        let mut theirs: lru::LruCache<u16, u64> = lru::LruCache::new(n);
        for step in 0..50_000u64 {
            let key = (next() % 100) as u16;
            match next() % 5 {
                0 | 1 => assert_eq!(ours.get(&key), theirs.get(&key), "get {step}"),
                2 => assert_eq!(ours.peek(&key), theirs.peek(&key), "peek {step}"),
                3 if step % 997 == 0 => {
                    ours.clear();
                    theirs.clear();
                }
                _ => assert_eq!(ours.put(key, step), theirs.put(key, step), "put {step}"),
            }
            assert_eq!(ours.len(), theirs.len(), "len {step}");
        }
        let theirs_order: Vec<&u16> = theirs.iter().map(|(k, _)| k).collect();
        assert_eq!(
            ours.keys_by_recency(),
            theirs_order,
            "final order, cap {cap}"
        );
    }
}

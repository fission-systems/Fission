//! Known answers frozen from independent implementations.
//!
//! The PR that introduced this crate first ran differential tests against
//! the crates it replaced (`sha2`, `dirs`, `lru`) on Linux and macOS CI; those
//! dev-dependencies were then dropped. The SHA-256 digests below come from
//! Python's `hashlib`, an implementation independent of both.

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
fn sha256_matches_hashlib_on_block_boundaries() {
    let cases = [
        (
            55,
            "a413a805d4eb9a0cef11bb08baac6bba16213697730d072b69d9c274c1ffb45f",
        ),
        (
            56,
            "a911265e91f735908d25b00cd6475128872408e812a0d0daa5c98461be4918d5",
        ),
        (
            64,
            "5efbc596f0585d72500dfe306893eeb9bbae4619d145785d8eafde97774a8ab0",
        ),
        (
            119,
            "ed2769035e7a7426625b33b35b2f1fb243a90c8c7c05f61e72d66b3dd9fcc591",
        ),
        (
            1000,
            "6cab8fadf0c8175a457db9766691e218e29aba2242355992a7d184b9afd0727b",
        ),
        (
            65537,
            "1cf9daa65e68b2bbee2f35fe36204ed3078fdfc475b8bf41157282426079e142",
        ),
    ];
    for (len, want) in cases {
        let data = lcg_bytes(len as u64, len);
        let got = fission_util::hex::to_hex(&fission_util::sha256::sha256(&data));
        assert_eq!(got, want, "len {len}");
        let mut h = fission_util::sha256::Sha256::new();
        for piece in data.chunks(37) {
            h.update(piece);
        }
        assert_eq!(
            fission_util::hex::to_hex(&h.finalize()),
            want,
            "streamed len {len}"
        );
    }
}

#[cfg(unix)]
#[test]
fn platform_dirs_follow_the_rules_for_this_host() {
    use fission_util::dirs;
    let Some(home) = dirs::home_dir() else {
        return;
    };
    assert!(home.is_absolute());
    if cfg!(target_os = "macos") {
        assert_eq!(dirs::cache_dir(), Some(home.join("Library/Caches")));
        let support = Some(home.join("Library/Application Support"));
        assert_eq!(dirs::config_dir(), support);
        assert_eq!(dirs::data_dir(), support);
        assert_eq!(dirs::data_local_dir(), support);
    } else {
        let xdg = |var: &str, default: &str| {
            std::env::var_os(var)
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(default))
        };
        assert_eq!(dirs::cache_dir(), Some(xdg("XDG_CACHE_HOME", ".cache")));
        assert_eq!(dirs::config_dir(), Some(xdg("XDG_CONFIG_HOME", ".config")));
        assert_eq!(dirs::data_dir(), Some(xdg("XDG_DATA_HOME", ".local/share")));
        assert_eq!(dirs::data_local_dir(), dirs::data_dir());
    }
}

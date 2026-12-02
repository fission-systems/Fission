//! Differential test against the `blake3` crate (dropped in this PR's last commit).

fn input(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn blake3_matches_blake3_crate() {
    let mut lens: Vec<usize> = (0..2100).collect();
    lens.extend([
        3072,
        4095,
        4096,
        4097,
        5120,
        8191,
        8192,
        8193,
        31744,
        102_400,
        (1 << 20) + 1,
    ]);
    for len in lens {
        let data = input(len);
        assert_eq!(
            fission_util::blake3::hash(&data).to_hex(),
            blake3::hash(&data).to_hex().to_string(),
            "len {len}"
        );
    }
    let data = input(300_000);
    let mut ours = fission_util::blake3::Hasher::new();
    let mut theirs = blake3::Hasher::new();
    for piece in data.chunks(777) {
        ours.update(piece);
        theirs.update(piece);
    }
    assert_eq!(ours.finalize().as_bytes(), theirs.finalize().as_bytes());
}

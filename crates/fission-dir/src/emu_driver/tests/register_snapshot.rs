use super::super::RegisterLocationCache;

#[test]
fn register_location_cache_reuses_case_insensitive_register_resolution() {
    let mut register_map = std::collections::HashMap::from([
        ("FpStatusWord".to_owned(), (2, 0x10, 4)),
        ("R5".to_owned(), (2, 0x20, 4)),
    ]);
    let mut cache = RegisterLocationCache::default();

    assert_eq!(
        cache.get_or_lookup(&register_map, "fpstatusword"),
        Some((2, 0x10, 4))
    );
    register_map.insert("fpstatusword".to_owned(), (2, 0x30, 4));
    assert_eq!(
        cache.get_or_lookup(&register_map, "fpstatusword"),
        Some((2, 0x10, 4))
    );
    assert_eq!(cache.0.len(), 1, "repeated lookups should reuse one entry");
}

#[test]
fn register_snapshot_reads_current_big_endian_bytes_after_caching_location() {
    let mut harness = super::tiny_elf_harness();
    let names = ["r5".to_owned()];

    harness.emu.write_register_u64("r5", 0x1234_5678).unwrap();
    assert_eq!(harness.registers(&names), [("r5".to_owned(), 0x1234_5678)]);

    harness.emu.write_register_u64("r5", 0xdead_beef).unwrap();
    assert_eq!(harness.registers(&names), [("r5".to_owned(), 0xdead_beef)]);
}

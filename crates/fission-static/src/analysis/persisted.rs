//! Program-wide analysis results kept between processes.
//!
//! Function discovery, the no-return set and the control-flow facts each
//! decode every instruction of the program, and every command used to redo
//! them on each start. They are functions of the loaded program and of the
//! tool, so each owner asks here for a [`Slot`]: the place in
//! [`fission_core::analysis_cache`] that belongs to this program's
//! [`LoadedBinary::state_fingerprint`]. There is no slot when the cache is
//! off, and then every owner computes as before.

use std::sync::Arc;

use fission_core::analysis_cache::{self, Decoder, Digest, Encoder, Store};
use fission_loader::loader::LoadedBinary;

/// One program's entry for one analysis.
pub(crate) struct Slot {
    store: Arc<Store>,
    namespace: &'static str,
    key: Digest,
}

/// The process-wide store's slot for `binary` in `namespace`, or `None` when
/// the cache is off. `version` is the namespace's payload layout: bump it
/// when the encoding or the meaning of the stored result changes.
pub(crate) fn slot(binary: &LoadedBinary, namespace: &'static str, version: u32) -> Option<Slot> {
    slot_in(analysis_cache::active()?, binary, namespace, version)
}

/// [`slot`] against a given store.
pub(crate) fn slot_in(
    store: Arc<Store>,
    binary: &LoadedBinary,
    namespace: &'static str,
    version: u32,
) -> Option<Slot> {
    let mut key = store.key(namespace, version);
    key.digest(&binary.state_fingerprint());
    Some(Slot {
        key: key.finish(),
        store,
        namespace,
    })
}

impl Slot {
    /// The stored result, when there is one and `decode` reads all of it.
    pub(crate) fn load<T>(&self, decode: impl FnOnce(&mut Decoder<'_>) -> Option<T>) -> Option<T> {
        let payload = self.store.load(self.namespace, &self.key)?;
        let mut decoder = Decoder::new(&payload);
        let value = decode(&mut decoder)?;
        decoder.finish()?;
        Some(value)
    }

    /// Store a result. Best effort.
    pub(crate) fn store(&self, encode: impl FnOnce(&mut Encoder)) {
        let mut encoder = Encoder::new();
        encode(&mut encoder);
        self.store_encoded(&encoder.finish());
    }

    /// Store a result that is encoded already. Best effort.
    pub(crate) fn store_encoded(&self, payload: &[u8]) {
        self.store.store(self.namespace, &self.key, payload);
    }
}

pub(crate) fn encode_addresses<'a>(
    out: &mut Encoder,
    addresses: impl ExactSizeIterator<Item = &'a u64>,
) {
    out.usize(addresses.len());
    for address in addresses {
        out.u64(*address);
    }
}

pub(crate) fn decode_addresses(input: &mut Decoder<'_>) -> Option<Vec<u64>> {
    let count = input.count(8)?;
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        addresses.push(input.u64()?);
    }
    Some(addresses)
}

pub(crate) fn encode_pairs(out: &mut Encoder, pairs: &[(u64, u64)]) {
    out.usize(pairs.len());
    for (first, second) in pairs {
        out.u64(*first).u64(*second);
    }
}

pub(crate) fn decode_pairs(input: &mut Decoder<'_>) -> Option<Vec<(u64, u64)>> {
    let count = input.count(16)?;
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        pairs.push((input.u64()?, input.u64()?));
    }
    Some(pairs)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A store in a fresh temporary directory. The directory lives as long
    /// as the returned guard.
    pub(crate) fn temp_store() -> (fission_util::tempdir::TempDir, Arc<Store>) {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let mut ambient = analysis_cache::Fingerprinter::new("fission-static.test");
        ambient.str("ambient");
        let store = Arc::new(Store::new(dir.path().join("cache"), ambient.finish()));
        (dir, store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    fn program(byte: u8) -> LoadedBinary {
        LoadedBinaryBuilder::new("slot.bin".into(), DataBuffer::Heap(vec![byte; 16]))
            .format("TEST")
            .image_base(0x1000)
            .build()
            .expect("fixture")
    }

    /// A slot answers with what was stored for its program, namespace and
    /// layout version, and only with a payload the reader took all of.
    #[test]
    fn a_slot_holds_one_programs_result_of_one_layout() {
        let (_dir, store) = test_support::temp_store();
        let binary = program(0x90);
        let pair = |input: &mut Decoder<'_>| Some((input.u64()?, input.u64()?));
        let entry = slot_in(store.clone(), &binary, "facts", 1).expect("slot");
        assert_eq!(entry.load(pair), None);
        entry.store(|out| {
            out.u64(7).u64(9);
        });
        assert_eq!(entry.load(pair), Some((7, 9)));

        // The same program loaded again, as another process holds it.
        let again = slot_in(store.clone(), &program(0x90), "facts", 1).expect("slot");
        assert_eq!(again.load(pair), Some((7, 9)));

        // Another program, another layout version and another namespace.
        let other_program = slot_in(store.clone(), &program(0xcc), "facts", 1).expect("slot");
        assert_eq!(other_program.load(pair), None);
        let other_version = slot_in(store.clone(), &binary, "facts", 2).expect("slot");
        assert_eq!(other_version.load(pair), None);
        let other_namespace = slot_in(store.clone(), &binary, "rows", 1).expect("slot");
        assert_eq!(other_namespace.load(pair), None);

        // A reader that takes less than the payload, or wants more, has not
        // read this result.
        assert_eq!(entry.load(|input| input.u64()), None);
        assert_eq!(
            entry.load(|input| Some((input.u64()?, input.u64()?, input.u64()?))),
            None
        );
        assert_eq!(entry.load(pair), Some((7, 9)));

        // A payload that is encoded already is stored as it is.
        let mut encoded = Encoder::new();
        encoded.u64(1).u64(2);
        other_program.store_encoded(&encoded.finish());
        assert_eq!(other_program.load(pair), Some((1, 2)));
        assert_eq!(entry.load(pair), Some((7, 9)));
    }

    #[test]
    fn address_lists_and_pairs_round_trip_and_reject_short_payloads() {
        let addresses = vec![0u64, 1, u64::MAX, 0x1000];
        let pairs = vec![(1u64, 2u64), (u64::MAX, 0)];
        let mut out = Encoder::new();
        encode_addresses(&mut out, addresses.iter());
        encode_pairs(&mut out, &pairs);
        let payload = out.finish();

        let mut input = Decoder::new(&payload);
        assert_eq!(decode_addresses(&mut input), Some(addresses));
        assert_eq!(decode_pairs(&mut input), Some(pairs));
        assert_eq!(input.finish(), Some(()));

        for len in 0..payload.len() {
            let mut input = Decoder::new(&payload[..len]);
            let whole = decode_addresses(&mut input).and_then(|_| decode_pairs(&mut input));
            assert_eq!(whole, None, "prefix of {len} bytes");
        }
    }
}

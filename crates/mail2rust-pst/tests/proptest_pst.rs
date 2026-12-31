#![forbid(unsafe_code)]

use mail2rust_pst::{ParsedPropertyContext, PstReader, TableContext, cyclic_crypt, depermute_bytes, permute_bytes};
use proptest::prelude::*;
use std::io::Cursor;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn cyclic_crypt_is_involution(
        original in prop::collection::vec(any::<u8>(), 0..=2048),
        bid in any::<u64>(),
    ) {
        let mut buf = original.clone();
        cyclic_crypt(&mut buf, bid);
        cyclic_crypt(&mut buf, bid);
        prop_assert_eq!(buf, original);
    }

    #[test]
    fn permute_depermute_is_involution(
        original in prop::collection::vec(any::<u8>(), 0..=2048),
    ) {
        let mut buf = original.clone();
        permute_bytes(&mut buf);
        depermute_bytes(&mut buf);
        prop_assert_eq!(buf, original);
    }

    #[test]
    fn arbitrary_bytes_never_panic_pst_reader(bytes in prop::collection::vec(any::<u8>(), 0..=4096)) {
        let _ = PstReader::open(Cursor::new(bytes));
    }

    #[test]
    fn unicode_magic_prefix_never_panic_pst_reader(tail in prop::collection::vec(any::<u8>(), 0..=4096)) {
        let mut buf = Vec::with_capacity(4 + tail.len());
        buf.extend_from_slice(b"!BDN");
        buf.extend_from_slice(&tail);
        let _ = PstReader::open(Cursor::new(buf));
    }

    #[test]
    fn arbitrary_bytes_never_panic_ltp(bytes in prop::collection::vec(any::<u8>(), 0..=2048)) {
        let _ = ParsedPropertyContext::parse(&bytes);
        let _ = TableContext::parse(&bytes);
    }
}

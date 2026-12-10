// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Persisted formats of range splits (implementation-rules.md §6; `embedded/splits.rs`,
//! PD-571, PD-573, PD-592): the range id sequence (version 1) and the split point records
//! (version 2, sticky; version 1 still read).

use rustegon_engine::embedded::splits::{
    SPLIT_POINT_FORMAT_VERSION, decode_split_point, range_id_sequence_key, split_point_key,
};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/formats/split_records/1"
);
const DIR_V2: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/formats/split_records/2"
);

#[test]
fn pd_571_range_id_sequence_v1_is_a_big_endian_u64_under_0x02_s_0x02() {
    assert_eq!(range_id_sequence_key(), vec![0x02, b's', 0x02]);
    let bytes = std::fs::read(format!("{DIR}/range_id_sequence.bin")).unwrap();
    assert_eq!(bytes, 1000u64.to_be_bytes().to_vec());
}

#[test]
fn pd_573_split_point_v1_is_its_version_byte_under_0x02_p_key_and_still_read() {
    assert_eq!(split_point_key(&[3, 0, 9]), vec![0x02, b'p', 3, 0, 9]);
    let bytes = std::fs::read(format!("{DIR}/split_point.bin")).unwrap();
    assert_eq!(bytes, vec![1]);
    decode_split_point(&bytes).unwrap();
}

#[test]
fn pd_592_split_point_v2_is_written_and_unknown_versions_are_refused() {
    let bytes = std::fs::read(format!("{DIR_V2}/split_point.bin")).unwrap();
    assert_eq!(bytes, vec![SPLIT_POINT_FORMAT_VERSION]);
    assert_eq!(SPLIT_POINT_FORMAT_VERSION, 2);
    decode_split_point(&bytes).unwrap();
    for bad in [&[][..], &[0], &[3], &[2, 0]] {
        assert!(decode_split_point(bad).is_err(), "{bad:?}");
    }
}

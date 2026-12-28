// SPDX-License-Identifier: Apache-2.0
//! The framing of the private records.
use cll_interval_checker::{frame_records, unframe_records, Error};

#[test]
fn framing_round_trips() {
    let records: Vec<Vec<u8>> = vec![vec![], vec![1], vec![2; 300], b"\x04read".to_vec()];
    let framed = frame_records(&records).unwrap();
    let expected: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
    assert_eq!(unframe_records(&framed).unwrap(), expected);
    assert_eq!(unframe_records(&[]).unwrap(), Vec::<&[u8]>::new());
}

#[test]
fn a_truncated_frame_is_refused() {
    let framed = frame_records(&[vec![7u8; 9]]).unwrap();
    // A cut length, and a record shorter than its length.
    assert_eq!(unframe_records(&framed[..3]), Err(Error::Framing));
    assert_eq!(
        unframe_records(&framed[..framed.len() - 1]),
        Err(Error::Framing)
    );
}

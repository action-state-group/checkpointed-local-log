// SPDX-License-Identifier: Apache-2.0
//! The draft -04 claims form: the crate emits it and reads it, and still
//! reads the -01 form (commitment as a CBOR array, proof as a map) that
//! earlier releases stored. Each form is read strictly as itself.

use cll::checkpoint::{
    checkpoint_to_cose, checkpoint_to_cose_legacy, cut_checkpoint, encode_checkpoint_claims_v01,
    verify_checkpoint_cose_offline, CheckpointRecord, CoseCheckpointVerification,
};
use cll::mmr::{add_leaf, leaf_hash, peaks, Hash, MemoryNodeStore, NodeReader};
use coset::cbor::value::Value as CborValue;
use coset::{CoseSign1, CoseSign1Builder, TaggedCborSerializable};
use ed25519_dalek::SigningKey;

const AT: &str = "2026-12-01T00:00:00Z";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn store(leaves: u64) -> MemoryNodeStore {
    let mut nodes = MemoryNodeStore::default();
    for i in 0..leaves {
        add_leaf(&mut nodes, leaf_hash(&[i as u8; 32])).unwrap();
    }
    nodes
}

fn peak_hashes(nodes: &MemoryNodeStore, size: u64) -> Vec<Hash> {
    peaks(size)
        .unwrap()
        .into_iter()
        .map(|p| nodes.node(p))
        .collect()
}

/// (record, -04 statement) for the log of `leaves` entries cut at `size` over `prev`.
fn cut(nodes: &MemoryNodeStore, size: u64, prev: u64) -> (CheckpointRecord, Vec<u8>) {
    let cut = cut_checkpoint(nodes, size, prev, "log-a", AT, &key()).unwrap();
    (cut.record, cut.statement.unwrap())
}

fn resign(statement: &[u8], payload: Vec<u8>) -> Vec<u8> {
    let sign1 = CoseSign1::from_tagged_slice(statement).unwrap();
    CoseSign1Builder::new()
        .protected(sign1.protected.header)
        .payload(payload)
        .create_signature(b"", |tbs| {
            ed25519_dalek::Signer::sign(&key(), tbs).to_bytes().to_vec()
        })
        .build()
        .to_tagged_vec()
        .unwrap()
}

/// `statement` naming EdDSA (-8), as the -01 writer does; its signature is
/// left for `resign` to replace.
fn as_eddsa(statement: &[u8]) -> Vec<u8> {
    let mut sign1 = CoseSign1::from_tagged_slice(statement).unwrap();
    sign1.protected.header.alg = Some(coset::Algorithm::Assigned(coset::iana::Algorithm::EdDSA));
    sign1.protected.original_data = None;
    sign1.to_tagged_vec().unwrap()
}

fn claims(statement: &[u8]) -> Vec<(CborValue, CborValue)> {
    let payload = CoseSign1::from_tagged_slice(statement)
        .unwrap()
        .payload
        .unwrap();
    coset::cbor::de::from_reader::<CborValue, _>(payload.as_slice())
        .unwrap()
        .into_map()
        .unwrap()
}

/// `statement` with one claim's value replaced in place (the order stays
/// deterministic), then signed again.
fn with_claim(statement: &[u8], name: &str, value: CborValue) -> Vec<u8> {
    let mut map = claims(statement);
    for (k, v) in map.iter_mut() {
        if k.as_text() == Some(name) {
            *v = value.clone();
        }
    }
    let mut payload = Vec::new();
    coset::cbor::ser::into_writer(&CborValue::Map(map), &mut payload).unwrap();
    resign(statement, payload)
}

fn claim(statement: &[u8], name: &str) -> CborValue {
    claims(statement)
        .into_iter()
        .find_map(|(k, v)| (k.as_text() == Some(name)).then_some(v))
        .unwrap()
}

/// The statement as whichever read takes it: the default one, or for the -01
/// form the named one.
fn read(statement: &[u8]) -> cll::checkpoint::CoseCheckpointVerification {
    let result = cll::checkpoint::verify_checkpoint_cose_offline(statement);
    if result.reason != Some(cll::checkpoint::EARLIER_FORM) {
        return result;
    }
    cll::checkpoint::verify_earlier_form_checkpoint_cose(
        statement,
        None,
        cll::checkpoint::SignatureProfile::Default,
    )
}

fn ok(statement: &[u8]) -> CoseCheckpointVerification {
    let result = read(statement);
    assert!(result.ok, "{:?}", result.errors);
    result
}

fn refused(statement: &[u8], why: &str) {
    let result = verify_checkpoint_cose_offline(statement);
    assert!(!result.ok, "accepted a checkpoint that {why}");
    assert!(result.decoded.is_none());
}

/// The same checkpoint as a -01 statement, from what the -04 one decodes to.
fn as_v01(record: &CheckpointRecord, statement: &[u8]) -> Vec<u8> {
    let decoded = ok(statement).decoded.unwrap();
    let prev = (decoded.prev_size > 0).then_some(decoded.prev_peak_hashes.as_slice());
    let payload = encode_checkpoint_claims_v01(
        record,
        &decoded.new_peak_hashes,
        prev,
        decoded.consistency_proof.as_ref(),
        decoded.cadence_seconds,
    )
    .unwrap();
    resign(statement, payload)
}

fn bytes(statement: &[u8], name: &str) -> Vec<u8> {
    claim(statement, name).into_bytes().unwrap()
}

#[test]
fn the_crate_emits_concatenated_peaks_and_a_byte_string_proof() {
    let nodes = store(7); // MMR(11) over MMR(4): the proof carries right peaks
    let (_, statement) = cut(&nodes, 11, 4);
    assert_eq!(bytes(&statement, "commitment").len(), 32 * 3);
    assert_eq!(bytes(&statement, "prev_commitment").len(), 32 * 2);
    let proof = bytes(&statement, "consistency_proof");
    let CborValue::Array(parts) = coset::cbor::de::from_reader(proof.as_slice()).unwrap() else {
        panic!("proof is not an array");
    };
    assert_eq!(parts.len(), 4);
    // Two old peaks, two paths, one covered new peak, two right peaks.
    assert_eq!(parts[2].as_array().unwrap().len(), 2);
    assert_eq!(parts[3].as_array().unwrap().len(), 2);
    let decoded = ok(&statement).decoded.unwrap();
    let p = decoded.consistency_proof.unwrap();
    assert_eq!(p.new_peaks.len(), 3);
    assert_eq!(p.old_peaks.len(), 2);
}

#[test]
fn first_idle_and_grown_checkpoints_verify_in_the_current_form() {
    let nodes = store(7);
    for (size, prev) in [(4, 0), (11, 4), (11, 11), (7, 4)] {
        let (_, statement) = cut(&nodes, size, prev);
        let decoded = ok(&statement).decoded.unwrap();
        assert_eq!((decoded.mmr_size, decoded.prev_size), (size, prev));
        assert_eq!(decoded.new_peak_hashes, peak_hashes(&nodes, size));
        assert_eq!(decoded.prev_peak_hashes, peak_hashes(&nodes, prev));
        assert_eq!(decoded.consistency_proof.is_some(), 0 < prev && prev < size);
    }
}

#[test]
fn a_stored_01_statement_still_verifies_and_reads_the_same() {
    let nodes = store(7);
    for (size, prev) in [(4, 0), (11, 4), (11, 11)] {
        let (record, current) = cut(&nodes, size, prev);
        let old = as_v01(&record, &current);
        assert_ne!(old, current);
        // The -01 form: an array commitment and, when it grew, a map proof.
        assert_eq!(bytes(&old, "commitment")[0] >> 5, 4);
        let (a, b) = (ok(&current).decoded.unwrap(), ok(&old).decoded.unwrap());
        assert_eq!(a.new_peak_hashes, b.new_peak_hashes);
        assert_eq!(a.prev_peak_hashes, b.prev_peak_hashes);
        assert_eq!(a.root, b.root);
        assert_eq!(a.consistency_proof, b.consistency_proof);
    }
}

#[test]
fn a_log_written_in_01_continues_in_the_current_form() {
    let nodes = store(7);
    let (record, first) = cut(&nodes, 4, 0);
    let old_first = as_v01(&record, &first);
    let (_, next) = cut(&nodes, 11, 4);
    let (old, new) = (ok(&old_first).decoded.unwrap(), ok(&next).decoded.unwrap());
    // The new checkpoint extends what the stored one committed to.
    assert_eq!(new.prev_size, old.mmr_size);
    assert_eq!(new.prev_root, old.root);
    assert_eq!(new.prev_peak_hashes, old.new_peak_hashes);
}

#[test]
fn a_current_form_commitment_that_is_not_whole_peaks_is_refused() {
    let nodes = store(7);
    let (_, statement) = cut(&nodes, 11, 4);
    let mut commitment = bytes(&statement, "commitment");
    commitment.pop();
    refused(
        &with_claim(&statement, "commitment", CborValue::Bytes(commitment)),
        "has a commitment of 95 bytes",
    );
    let mut commitment = bytes(&statement, "commitment");
    commitment.truncate(64); // two peaks where size 11 has three
    refused(
        &with_claim(&statement, "commitment", CborValue::Bytes(commitment)),
        "has too few peaks",
    );
}

fn proof_parts(statement: &[u8]) -> Vec<CborValue> {
    let raw = bytes(statement, "consistency_proof");
    coset::cbor::de::from_reader::<CborValue, _>(raw.as_slice())
        .unwrap()
        .into_array()
        .unwrap()
}

fn with_proof(statement: &[u8], parts: Vec<CborValue>) -> Vec<u8> {
    let mut out = Vec::new();
    coset::cbor::ser::into_writer(&CborValue::Array(parts), &mut out).unwrap();
    with_claim(statement, "consistency_proof", CborValue::Bytes(out))
}

#[test]
fn a_current_form_proof_with_wrong_right_peaks_or_sizes_is_refused() {
    let nodes = store(7);
    let (_, statement) = cut(&nodes, 11, 4);

    // Untouched parts rebuild the statement unchanged.
    ok(&with_proof(&statement, proof_parts(&statement)));

    // A right peak that is not the new accumulator's.
    let mut parts = proof_parts(&statement);
    let CborValue::Array(right) = &mut parts[3] else {
        panic!()
    };
    right.swap(0, 1);
    refused(
        &with_proof(&statement, parts),
        "has its right peaks swapped",
    );

    // One right peak too few (the paths reach one peak, not two).
    let mut parts = proof_parts(&statement);
    let CborValue::Array(right) = &mut parts[3] else {
        panic!()
    };
    right.remove(0);
    refused(&with_proof(&statement, parts), "has too few right peaks");

    // A proof for other sizes.
    let mut parts = proof_parts(&statement);
    parts[1] = CborValue::from(15u64);
    refused(&with_proof(&statement, parts), "bridges other sizes");
    let mut parts = proof_parts(&statement);
    parts[0] = CborValue::from(3u64);
    refused(&with_proof(&statement, parts), "starts at another size");

    // A path node altered: the proof no longer verifies.
    let mut parts = proof_parts(&statement);
    let CborValue::Array(paths) = &mut parts[2] else {
        panic!()
    };
    let CborValue::Array(path) = &mut paths[0] else {
        panic!()
    };
    path[0] = CborValue::Bytes(vec![9; 32]);
    refused(&with_proof(&statement, parts), "has a wrong path node");

    // Bytes after the array are not the one deterministic encoding.
    let mut raw = bytes(&statement, "consistency_proof");
    raw.push(0);
    refused(
        &with_claim(&statement, "consistency_proof", CborValue::Bytes(raw)),
        "has trailing bytes in its proof",
    );
}

#[test]
fn the_forms_are_not_mixed() {
    let nodes = store(7);
    let (record, statement) = cut(&nodes, 11, 4);
    let old = as_v01(&record, &statement);
    // A -01 map proof beside a -04 commitment, and a -04 proof beside a -01
    // commitment, are neither form.
    refused(
        &with_claim(
            &statement,
            "consistency_proof",
            claim(&old, "consistency_proof"),
        ),
        "mixes a map proof with concatenated peaks",
    );
    refused(
        &with_claim(
            &old,
            "consistency_proof",
            claim(&statement, "consistency_proof"),
        ),
        "mixes a byte-string proof with an array commitment",
    );
    refused(
        &with_claim(&old, "commitment", claim(&statement, "commitment")),
        "mixes concatenated peaks with a map proof",
    );
}

/// `statement` with one claim added (or its value replaced) and the map put
/// back in deterministic order, then signed again.
fn with_added_claim(statement: &[u8], name: &str, value: CborValue) -> Vec<u8> {
    let mut map = claims(statement);
    map.retain(|(k, _)| k.as_text() != Some(name));
    map.push((CborValue::Text(name.to_string()), value));
    map.sort_by_key(|(k, _)| {
        let text = k.as_text().unwrap().to_string();
        (text.len(), text)
    });
    let mut payload = Vec::new();
    coset::cbor::ser::into_writer(&CborValue::Map(map), &mut payload).unwrap();
    resign(statement, payload)
}

#[test]
fn a_leaf_count_is_checked_when_present() {
    let nodes = store(7);
    for (size, prev) in [(4, 0), (11, 4), (11, 11)] {
        let (_, statement) = cut(&nodes, size, prev);
        let leaves = cll::mmr::leaf_count(size).unwrap();
        ok(&with_added_claim(
            &statement,
            "leaf_count",
            CborValue::Integer(leaves.into()),
        ));
        for wrong in [leaves + 1, 0, 11] {
            if wrong != leaves {
                refused(
                    &with_added_claim(&statement, "leaf_count", CborValue::Integer(wrong.into())),
                    "carries a wrong leaf_count",
                );
            }
        }
        refused(
            &with_added_claim(&statement, "leaf_count", CborValue::Text("7".into())),
            "carries a leaf_count that is not an integer",
        );
        // A tagged bignum holding the right number is not a CBOR uint.
        refused(
            &with_added_claim(
                &statement,
                "leaf_count",
                CborValue::Tag(2, Box::new(CborValue::Bytes(vec![leaves as u8]))),
            ),
            "carries a leaf_count that is not an integer",
        );
    }
}

#[test]
fn the_empty_log_has_a_zero_length_commitment() {
    let nodes = store(0);
    let (_, statement) = cut(&nodes, 0, 0);
    assert!(bytes(&statement, "commitment").is_empty());
    let decoded = ok(&statement).decoded.unwrap();
    assert_eq!((decoded.mmr_size, decoded.prev_size), (0, 0));
    assert!(decoded.new_peak_hashes.is_empty());
    ok(&with_added_claim(
        &statement,
        "leaf_count",
        CborValue::Integer(0.into()),
    ));
    refused(
        &with_added_claim(&statement, "leaf_count", CborValue::Integer(1.into())),
        "carries a leaf_count for an empty log",
    );
    // A positive size needs its peaks.
    let (_, other) = cut(&store(3), 4, 0);
    refused(
        &with_claim(&other, "commitment", CborValue::Bytes(Vec::new())),
        "has an empty commitment at size 4",
    );
}

#[test]
fn a_concatenation_that_is_also_a_cbor_array_of_peaks_is_read_by_its_size() {
    // 31 peaks as a canonical CBOR array are 1056 bytes: 33 peaks of 32.
    let mut array = vec![0x98, 31];
    for i in 0..31u8 {
        array.extend_from_slice(&[0x58, 32]);
        array.extend_from_slice(&[i; 32]);
    }
    assert_eq!(array.len(), 33 * 32);
    let leaves: u64 = (1 << 33) - 1; // 33 peaks
    let size = 2 * leaves - 33;
    assert_eq!(peaks(size).unwrap().len(), 33);
    let (_, statement) = cut(&store(3), 4, 0);
    let statement = with_claim(&statement, "log_size", CborValue::Integer(size.into()));
    let statement = with_claim(&statement, "commitment", CborValue::Bytes(array.clone()));
    let decoded = ok(&statement).decoded.unwrap();
    assert_eq!(decoded.new_peak_hashes.len(), 33);
    assert_eq!(decoded.new_peak_hashes[0].to_vec(), array[..32].to_vec());
    // The same bytes at a size with 31 peaks are the -01 array.
    let leaves: u64 = (1 << 31) - 1;
    let size = 2 * leaves - 31;
    assert_eq!(peaks(size).unwrap().len(), 31);
    let statement = with_claim(&statement, "log_size", CborValue::Integer(size.into()));
    let decoded = ok(&statement).decoded.unwrap();
    assert_eq!(decoded.new_peak_hashes.len(), 31);
    assert_eq!(decoded.new_peak_hashes[0], [0u8; 32]);
}

/// What `cut` computes, kept so a test can write the same checkpoint both ways.
fn legacy_inputs(
    nodes: &MemoryNodeStore,
    size: u64,
    prev: u64,
) -> (
    CheckpointRecord,
    Vec<Hash>,
    Option<Vec<Hash>>,
    Option<cll::mmr::ConsistencyProof>,
) {
    let (record, statement) = cut(nodes, size, prev);
    let decoded = ok(&statement).decoded.unwrap();
    let prev_peaks = (prev > 0).then(|| decoded.prev_peak_hashes.clone());
    (
        record,
        decoded.new_peak_hashes,
        prev_peaks,
        decoded.consistency_proof,
    )
}

#[test]
fn the_legacy_writer_emits_01_claims_and_leaves_the_default_alone() {
    let nodes = store(7);
    // (4, 0) is a first checkpoint, (11, 11) a heartbeat, the rest growths.
    for (size, prev) in [(4, 0), (7, 4), (11, 4), (11, 11), (11, 7)] {
        let (record, new, prev_peaks, proof) = legacy_inputs(&nodes, size, prev);
        let legacy = checkpoint_to_cose_legacy(
            &record,
            &key(),
            &new,
            prev_peaks.as_deref(),
            proof.as_ref(),
            Some(900),
        )
        .unwrap();
        let default = checkpoint_to_cose(
            &record,
            &key(),
            &new,
            prev_peaks.as_deref(),
            proof.as_ref(),
            Some(900),
        )
        .unwrap();
        assert_ne!(legacy, default);
        // The -01 form: an array commitment and, when it grew, a map proof.
        assert_eq!(bytes(&legacy, "commitment")[0] >> 5, 4);
        if prev > 0 && prev < size {
            assert!(matches!(
                claim(&legacy, "consistency_proof"),
                CborValue::Map(_)
            ));
            assert!(matches!(
                claim(&default, "consistency_proof"),
                CborValue::Bytes(_)
            ));
        }
        assert!(matches!(claim(&default, "commitment"), CborValue::Bytes(c) if c.len() % 32 == 0));
        // It reads back as the same checkpoint, cadence included.
        let (a, b) = (ok(&default).decoded.unwrap(), ok(&legacy).decoded.unwrap());
        assert_eq!(a.new_peak_hashes, b.new_peak_hashes);
        assert_eq!(a.prev_peak_hashes, b.prev_peak_hashes);
        assert_eq!(a.consistency_proof, b.consistency_proof);
        assert_eq!(b.cadence_seconds, Some(900));
        // Ed25519 is deterministic, so it is the -04 statement's claims
        // rewritten by `as_v01` and signed again.
        let rewritten = {
            let payload = encode_checkpoint_claims_v01(
                &record,
                &new,
                prev_peaks.as_deref(),
                proof.as_ref(),
                Some(900),
            )
            .unwrap();
            resign(&as_eddsa(&default), payload)
        };
        assert_eq!(legacy, rewritten);
    }
}

#[test]
fn the_legacy_writer_keeps_the_shape_checks() {
    let nodes = store(7);
    let (record, new, prev_peaks, proof) = legacy_inputs(&nodes, 11, 4);
    // Growth without its proof.
    assert!(
        checkpoint_to_cose_legacy(&record, &key(), &new, prev_peaks.as_deref(), None, None)
            .is_err()
    );
    // A proof on a first checkpoint.
    let (first, first_new, _, _) = legacy_inputs(&nodes, 4, 0);
    assert!(
        checkpoint_to_cose_legacy(&first, &key(), &first_new, None, proof.as_ref(), None).is_err()
    );
    // A checkpoint that did not grow, with a proof, or with other peaks.
    let (idle, idle_new, idle_prev, _) = legacy_inputs(&nodes, 11, 11);
    assert!(checkpoint_to_cose_legacy(
        &idle,
        &key(),
        &idle_new,
        idle_prev.as_deref(),
        proof.as_ref(),
        None
    )
    .is_err());
    let other = peak_hashes(&nodes, 4);
    assert!(checkpoint_to_cose_legacy(&idle, &key(), &idle_new, Some(&other), None, None).is_err());
}

#[test]
fn the_legacy_writer_refuses_a_proof_naming_other_peaks() {
    let nodes = store(7);
    let (record, new, prev_peaks, proof) = legacy_inputs(&nodes, 11, 4);
    let mut bad = proof.clone().unwrap();
    bad.old_peaks.clear();
    assert!(checkpoint_to_cose_legacy(
        &record,
        &key(),
        &new,
        prev_peaks.as_deref(),
        Some(&bad),
        None
    )
    .is_err());
    let mut bad = proof.unwrap();
    bad.new_peaks.pop();
    assert!(checkpoint_to_cose_legacy(
        &record,
        &key(),
        &new,
        prev_peaks.as_deref(),
        Some(&bad),
        None
    )
    .is_err());
}

#[test]
fn wire02_refuses_an_issued_at_that_is_not_a_date() {
    let nodes = store(3);
    let (_, statement) = cut(&nodes, 4, 0);
    let public = key().verifying_key().to_bytes();
    assert!(cll::wire02::verify_wire02_checkpoint(&statement, &public).is_ok());
    for text in ["yesterday", "", "2026-02-30T00:00:00Z"] {
        let changed = with_claim(&statement, "issued_at", CborValue::Text(text.into()));
        let error = cll::wire02::verify_wire02_checkpoint(&changed, &public).unwrap_err();
        assert!(error.to_string().contains("issued_at"), "{text}: {error}");
    }
}

#[test]
fn nesting_in_the_second_place_of_every_array_is_refused_without_overflowing() {
    // The unprotected header's own count starts once, at the statement's array.
    let mut statement = vec![0xd2, 0x84, 0x40];
    statement.extend([0x82, 0x00].repeat(32_000));
    statement.push(0x00);
    assert_eq!(
        cll::checkpoint::checkpoint_outcome(&statement, None),
        cll::checkpoint::CheckpointOutcome::Malformed
    );
}

#[test]
fn a_01_statement_is_reported_as_the_earlier_form_and_not_verified() {
    let nodes = store(3);
    let (record, current) = cut(&nodes, 4, 0);
    let old = as_v01(&record, &current);
    let result = verify_checkpoint_cose_offline(&old);
    assert_eq!(
        (result.ok, result.reason, result.decoded.is_none()),
        (false, Some(cll::checkpoint::EARLIER_FORM), true)
    );
    assert_eq!(result.errors, [cll::checkpoint::EARLIER_FORM_SENTENCE]);
    assert_eq!(
        cll::checkpoint::checkpoint_outcome(&old, None),
        cll::checkpoint::CheckpointOutcome::EarlierForm
    );
    // The named read is for that form alone.
    let named = |statement: &[u8]| {
        cll::checkpoint::verify_earlier_form_checkpoint_cose(
            statement,
            None,
            cll::checkpoint::SignatureProfile::Default,
        )
    };
    assert!(named(&old).ok && !named(&current).ok);
}

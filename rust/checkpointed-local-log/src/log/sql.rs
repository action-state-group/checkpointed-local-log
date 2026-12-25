//! Row codecs shared by the SQLite and MySQL backends
//! (docs/backend-contract.md, "Relational schema").
//!
//! `cll_meta.state` holds the state JSON with empty `nodes` and `witnesses`;
//! `cll_nodes` and `cll_witnesses` are authoritative for those collections,
//! and witness JSON repeats the indexed `checkpoint_size` and `attempts`.

use super::wire::{self, WireState, WireWitness};
use super::{
    Entry, Error, ErrorCode, LogHash, Result, State, Timestamp, WitnessState, MAX_PORTABLE_INTEGER,
};
use std::collections::HashSet;

/// The metadata projection: the state JSON without nodes and witness rows.
pub(crate) fn metadata_json(state: &State) -> Result<Vec<u8>> {
    encode(&wire::state_to_wire(&state.clone_header())?)
}

/// [`metadata_json`] that names, last, the leaf format of a log in the newer
/// one. Only a store that guards such a log writes it.
pub(crate) fn metadata_json_with_leaf(state: &State) -> Result<Vec<u8>> {
    #[derive(serde::Serialize)]
    struct Marked {
        #[serde(flatten)]
        state: wire::WireState,
        leaf: &'static str,
    }
    encode(&Marked {
        state: wire::state_to_wire(&state.clone_header())?,
        leaf: crate::mmr::LeafFormat::Mmr01.as_str(),
    })
}

/// The stored state of a MySQL or PostgreSQL log in the `mmr-profile-01` leaf
/// format. Its size is the member `leafSize`, not `size`, which every earlier
/// release requires: such a release cannot load the state, so it writes no
/// leaf and no checkpoint.
#[cfg(any(feature = "mysql", feature = "postgres"))]
pub(crate) fn guarded_metadata_json(state: &State) -> Result<Vec<u8>> {
    const SIZE: &[u8] = br#"{"size":"#;
    let marked = metadata_json_with_leaf(state)?;
    // `size` is the first member of the state.
    let rest = marked
        .strip_prefix(SIZE)
        .ok_or_else(|| Error::corrupt("encode CLL metadata: size is not first"))?;
    Ok([br#"{"leafSize":"#.as_slice(), rest].concat())
}

/// One complete witness row's JSON.
pub(crate) fn witness_json(row: &WitnessState) -> Result<Vec<u8>> {
    encode(&wire::witness_to_wire(row)?)
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| Error::corrupt(format!("encode row JSON: {e}")))
}

/// A stored witness row with its indexed columns.
pub(crate) struct WitnessRow {
    pub witness_id: String,
    pub checkpoint_size: String,
    pub attempts: i64,
    pub json: Vec<u8>,
}

/// Decodes a witness row of a log of the hash `hash` and rejects JSON that
/// disagrees with its index.
pub(crate) fn witness_from_row(row: &WitnessRow, hash: LogHash) -> Result<WitnessState> {
    let wire: WireWitness = serde_json::from_slice(&row.json)
        .map_err(|e| Error::corrupt(format!("decode witness row: {e}")))?;
    if wire.witness_id != row.witness_id
        || wire.checkpoint_size != row.checkpoint_size
        || i64::from(wire.attempts) != row.attempts
    {
        return Err(Error::corrupt("witness index disagrees with its JSON"));
    }
    wire::witness_from_wire(&wire, hash)
}

/// Decodes the metadata row alone: the state without nodes and witness rows,
/// whose `size` is the number of stored nodes.
pub(crate) fn header_from_metadata(metadata: &[u8], hash: LogHash) -> Result<State> {
    let mut wire = state_from_metadata(metadata)?;
    wire.nodes.clear();
    wire.witnesses.clear();
    wire::decode_state(&wire, hash, super::ErrorCode::Corrupt)
}

/// The stored state in either form: with `size`, or with `leafSize`.
fn state_from_metadata(metadata: &[u8]) -> Result<WireState> {
    let decode = |e: serde_json::Error| Error::corrupt(format!("decode CLL metadata: {e}"));
    let mut value: serde_json::Value = serde_json::from_slice(metadata).map_err(decode)?;
    let Some(members) = value.as_object_mut() else {
        return serde_json::from_slice(metadata).map_err(decode);
    };
    match members.remove("leafSize") {
        None => serde_json::from_slice(metadata).map_err(decode),
        Some(size) => {
            let leaf = members.get("leaf").and_then(serde_json::Value::as_str);
            if members.contains_key("size") || leaf != Some(crate::mmr::LeafFormat::Mmr01.as_str())
            {
                return Err(Error::corrupt("stored CLL size is ambiguous"));
            }
            members.insert("size".into(), size);
            serde_json::from_value(value).map_err(decode)
        }
    }
}

/// Assembles and validates the full state from metadata, ordered node rows
/// and witness rows.
pub(crate) fn state_from_rows(
    hash: LogHash,
    metadata: &[u8],
    nodes: Vec<(u64, Vec<u8>)>,
    witnesses: &[WitnessRow],
) -> Result<State> {
    let mut state = header_from_metadata(metadata, hash)?;
    for (expected, (position, node)) in nodes.into_iter().enumerate() {
        if position != expected as u64 {
            return Err(Error::corrupt("stored node positions are not dense"));
        }
        state.nodes.push(node);
    }
    state.witnesses = witnesses
        .iter()
        .map(|row| witness_from_row(row, hash))
        .collect::<Result<_>>()?;
    super::engine::validate_state(&state, super::ErrorCode::Corrupt)?;
    Ok(state)
}

/// Decodes witness rows on their own (for `pendingWitnesses`), rejecting a
/// duplicated key.
pub(crate) fn witnesses_from_rows(rows: &[WitnessRow], hash: LogHash) -> Result<Vec<WitnessState>> {
    let mut seen = HashSet::new();
    rows.iter()
        .map(|row| {
            let value = witness_from_row(row, hash)?;
            if !seen.insert((value.witness_id.clone(), value.checkpoint_size)) {
                return Err(Error::corrupt("duplicate witness key"));
            }
            Ok(value)
        })
        .collect()
}

/// Decodes one stored entry row of a log of the hash `hash`.
pub(crate) fn entry_from_row(
    seq: i128,
    value: Vec<u8>,
    appended_at: &str,
    hash: LogHash,
) -> Result<Entry> {
    if seq < 1 || seq > i128::from(MAX_PORTABLE_INTEGER) || value.len() != hash.size() {
        return Err(Error::corrupt("stored entry is invalid"));
    }
    Ok(Entry {
        seq: seq as u64,
        value,
        appended_at: stored_time(appended_at)?,
    })
}

/// Checks one row of the open-time entry scan: dense from 1, the log hash's
/// width, a portable time.
pub(crate) fn check_entry_row(
    expected: u64,
    seq: i128,
    width: i64,
    appended_at: &str,
    hash: LogHash,
) -> Result<()> {
    if seq != i128::from(expected) || expected > MAX_PORTABLE_INTEGER || width != hash.size() as i64
    {
        return Err(Error::corrupt("stored entries are not dense and valid"));
    }
    stored_time(appended_at).map(drop)
}

fn stored_time(text: &str) -> Result<Timestamp> {
    match Timestamp::parse(text) {
        Ok(time) if time.is_portable() => Ok(time),
        _ => Err(Error::corrupt("stored entry time is invalid")),
    }
}

/// The node and witness rows a commit adds, given the stored and new state.
pub(crate) fn added_rows<'a>(
    current: &State,
    updated: &'a State,
) -> (&'a [Vec<u8>], &'a [WitnessState]) {
    (
        &updated.nodes[current.nodes.len()..],
        &updated.witnesses[current.witnesses.len()..],
    )
}

impl State {
    /// The bounded fields of a state, without its nodes and witness rows.
    pub(crate) fn clone_header(&self) -> State {
        State {
            size: self.size,
            nodes: Vec::new(),
            indexed_seq: self.indexed_seq,
            first_pending_at: self.first_pending_at,
            checkpoint: self.checkpoint.clone(),
            witnesses: Vec::new(),
            hash: self.hash,
        }
    }
}

/// The entry count from the log's `MAX(seq)`, `None` for an empty log.
pub(crate) fn entry_count(last: Option<i128>) -> Result<u64> {
    match last {
        None => Ok(0),
        Some(seq) if (1..=i128::from(MAX_PORTABLE_INTEGER)).contains(&seq) => Ok(seq as u64),
        Some(_) => Err(Error::corrupt(
            "stored entry sequence is outside the portable range",
        )),
    }
}

/// A log and its hash, which picks the tables it lives in: a `sha256` log
/// uses `cll_*`, a `sha384` log `cll384_*` with 48-byte values (Go's
/// `logRef`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Log<'a> {
    pub id: &'a str,
    pub hash: LogHash,
}

/// The `cll_*` names a `sha384` log's statements rename, and MySQL's fixed
/// value width.
const SHA384_NAMES: [(&str, &str); 6] = [
    ("cll_meta", "cll384_meta"),
    ("cll_entries", "cll384_entries"),
    ("cll_nodes", "cll384_nodes"),
    ("cll_witnesses", "cll384_witnesses"),
    ("uq_cll_entry", "uq_cll384_entry"),
    ("BINARY(32)", "BINARY(48)"),
];

impl Log<'_> {
    /// `query`, written over the `cll_*` tables, for this log's own. A
    /// `sha256` log's statements are used as written, so its database is
    /// what it always was.
    pub(crate) fn sql(&self, query: &str) -> String {
        sql_for(self.hash, query)
    }
}

/// [`Log::sql`] for a log of the hash `hash`.
pub(crate) fn sql_for(hash: LogHash, query: &str) -> String {
    match hash {
        LogHash::Sha256 => query.to_owned(),
        LogHash::Sha384 => SHA384_NAMES
            .iter()
            .fold(query.to_owned(), |query, (from, to)| {
                query.replace(from, to)
            }),
    }
}

/// The hash whose tables hold `log_id`, given whether each hash's metadata
/// table holds it (Go's `resolveLog`). Creating (`initialize`) uses `want`,
/// `sha256` when `None`, and refuses an ID the other hash alone already
/// uses. Opening with `want` reads only that hash's tables; without it the
/// hash is the one found, and an ID found under both is refused: open one
/// with `open_with_hash`.
pub(crate) fn resolve_log(
    log_id: &str,
    found_sha256: bool,
    found_sha384: bool,
    want: Option<LogHash>,
    initialize: bool,
) -> Result<LogHash> {
    let found = |hash| match hash {
        LogHash::Sha256 => found_sha256,
        LogHash::Sha384 => found_sha384,
    };
    let other = |hash| match hash {
        LogHash::Sha256 => LogHash::Sha384,
        LogHash::Sha384 => LogHash::Sha256,
    };
    if initialize || want.is_some() {
        let want = want.unwrap_or_default();
        if found(other(want)) && !found(want) {
            return Err(unsupported_hash(
                other(want),
                &format!("log \"{log_id}\" is a {} log, not {want}", other(want)),
            ));
        }
        return Ok(want);
    }
    match (found_sha256, found_sha384) {
        (true, true) => Err(unsupported_hash(
            LogHash::Sha384,
            &format!("log \"{log_id}\" exists as both a sha256 and a sha384 log; open one with open_with_hash"),
        )),
        (false, true) => Ok(LogHash::Sha384),
        _ => Ok(LogHash::Sha256),
    }
}

/// `unsupported`, naming the log hash found (Go's `cll.UnsupportedHash`).
pub(crate) fn unsupported_hash(found: LogHash, reason: &str) -> Error {
    Error::new(
        ErrorCode::Unsupported,
        format!("log hash \"{found}\": {reason}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "mysql", feature = "postgres"))]
    #[test]
    fn guarded_metadata_hides_the_size_from_earlier_releases() {
        let guarded = guarded_metadata_json(&State::default()).unwrap();
        let text = String::from_utf8(guarded.clone()).unwrap();
        assert!(text.starts_with(r#"{"leafSize":"0","#), "{text}");
        assert!(!text.contains(r#""size""#), "{text}");
        assert_eq!(
            header_from_metadata(&guarded, LogHash::Sha256)
                .unwrap()
                .size,
            0
        );
        for bad in [
            r#"{"leafSize":"0","size":"0","indexedSeq":"0","nodes":[],"witnesses":[],"leaf":"mmr-profile-01"}"#,
            r#"{"leafSize":"0","indexedSeq":"0","nodes":[],"witnesses":[]}"#,
            r#"{"leafSize":null,"size":"0","indexedSeq":"0","nodes":[],"witnesses":[]}"#,
            r#"{"leafSize":0,"indexedSeq":"0","nodes":[],"witnesses":[],"leaf":"mmr-profile-01"}"#,
        ] {
            let error = header_from_metadata(bad.as_bytes(), LogHash::Sha256).unwrap_err();
            assert_eq!(error.code(), ErrorCode::Corrupt, "{bad}");
        }
    }

    #[test]
    fn metadata_omits_collections_and_rows_must_agree() {
        let empty = metadata_json(&State::default()).unwrap();
        assert_eq!(
            empty,
            br#"{"size":"0","indexedSeq":"0","nodes":[],"witnesses":[]}"#
        );
        let row = WitnessRow {
            witness_id: "w".into(),
            checkpoint_size: "1".into(),
            attempts: 1,
            json: br#"{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":0,"nextAttemptAt":"2026-09-01T12:00:00.000Z","permanent":false}"#.to_vec(),
        };
        assert_eq!(
            witness_from_row(&row, LogHash::Sha256).unwrap_err().code(),
            super::super::ErrorCode::Corrupt
        );
        let gap = state_from_rows(LogHash::Sha256, &empty, vec![(1, vec![0; 32])], &[]);
        assert_eq!(gap.unwrap_err().code(), super::super::ErrorCode::Corrupt);
        assert!(check_entry_row(1, 2, 32, "2026-09-01T12:00:00.000Z", LogHash::Sha256).is_err());
        assert!(entry_from_row(1, vec![0; 32], "2026-09-01T12:00:00Z", LogHash::Sha256).is_err());
    }

    #[test]
    fn entry_count_is_the_last_portable_sequence() {
        assert_eq!(entry_count(None).unwrap(), 0);
        assert_eq!(entry_count(Some(3)).unwrap(), 3);
        let max = i128::from(MAX_PORTABLE_INTEGER);
        assert_eq!(entry_count(Some(max)).unwrap(), MAX_PORTABLE_INTEGER);
        for bad in [0, -1, max + 1] {
            assert_eq!(
                entry_count(Some(bad)).unwrap_err().code(),
                super::super::ErrorCode::Corrupt
            );
        }
    }
}

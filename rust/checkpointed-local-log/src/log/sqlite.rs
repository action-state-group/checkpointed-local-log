//! The SQLite backend (Cargo feature `sqlite`): the shared relational schema
//! of docs/backend-contract.md, byte-for-byte the DDL Go, TypeScript and
//! Python use, so any of them opens a database another wrote.
//!
//! [`SqliteStore::init`] creates the tables (in WAL mode) and the log's
//! metadata row and is idempotent. A `sha256` log lives in the `cll_*`
//! tables; a `sha384` log (MMR_SHA384, the CNSA 2.0 profile's log) in the
//! `cll384_*` tables, the same DDL renamed, created by
//! [`SqliteStore::init_with_hash`]. [`SqliteStore::open`] reads the log's
//! hash from the tables that hold it. [`SqliteStore::open`] requires both and
//! never creates them. Writers serialize with `BEGIN IMMEDIATE` and a bounded
//! busy wait; contention left after it is `contention`. One database holds
//! any number of logs, keyed by log ID, beside the application's own tables.
//! [`SqliteStore`] is [`Transactional`]: [`SqliteTransaction`] commits the
//! application's rows together with the log.

/// The driver whose [`Connection`] [`SqliteTransaction::connection`] returns.
/// Its major version is part of this crate's public API.
pub use rusqlite;

use super::engine;
use super::sql::{self, Log, WitnessRow};
use super::txn::{self, Owner};
use super::{
    validate_identifier, AppendInput, AppendOutcome, AppendResult, Backend, CheckpointStateStore,
    Entry, EntryCounter, EntrySource, EntryStore, Error, ErrorCode, LogHash, LogTransaction,
    Result, State, StateAppend, Timestamp, Transactional, WitnessState, WitnessStateStore,
};
use rusqlite::types::ValueRef;
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// The shared SQLite DDL (docs/backend-contract.md, "Relational schema").
pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS cll_meta (
  log_id TEXT PRIMARY KEY,
  state BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS cll_entries (
  log_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  value BLOB NOT NULL,
  appended_at TEXT NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE(log_id, value)
);
CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id TEXT NOT NULL,
  position INTEGER NOT NULL,
  node BLOB NOT NULL,
  PRIMARY KEY(log_id, position)
);
CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id TEXT NOT NULL,
  witness_id TEXT NOT NULL,
  checkpoint_size TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  witness BLOB NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
);";

/// Guards the logs in the mmr-profile-01 leaf format, which their stored state
/// names. A release that knows only the older leaf rewrites the state without
/// the name; refusing that keeps it from signing a checkpoint over leaves of
/// both formats. The first such log's commit creates it. The hex is the bytes
/// of `"leaf":"mmr-profile-01"`, which hold in any database encoding.
const LEAF_TRIGGER: &str = "CREATE TRIGGER IF NOT EXISTS cll_meta_leaf BEFORE UPDATE OF state ON cll_meta
WHEN instr(CAST(OLD.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')>0 AND instr(CAST(NEW.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')=0
BEGIN SELECT RAISE(ABORT,'log is in the mmr-profile-01 leaf format: this checkpointed-local-log release cannot write it'); END";

/// How long a writer waits for another before reporting `contention`.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// A [`Backend`] over one log in a SQLite database. The handle owns one
/// connection; operations on it serialize.
#[derive(Debug)]
pub struct SqliteStore {
    conn: Mutex<Option<Connection>>,
    owner: Owner,
    log_id: String,
    hash: LogHash,
}

fn classify(error: rusqlite::Error) -> Error {
    let code = match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            ErrorCode::Contention
        }
        // A stored value of the wrong type is durable data of the wrong
        // shape, not an operational failure.
        _ if matches!(
            error,
            rusqlite::Error::InvalidColumnType(..)
                | rusqlite::Error::FromSqlConversionFailure(..)
                | rusqlite::Error::IntegralValueOutOfRange(..)
                | rusqlite::Error::Utf8Error(..)
        ) =>
        {
            ErrorCode::Corrupt
        }
        _ => ErrorCode::Storage,
    };
    Error::with_source(code, "SQLite", error)
}

/// Reads an entry value, which must be a BLOB.
fn entry_value(value: ValueRef<'_>) -> rusqlite::Result<Vec<u8>> {
    match value {
        ValueRef::Blob(b) => Ok(b.to_vec()),
        other => Err(rusqlite::Error::InvalidColumnType(
            1,
            "value".into(),
            other.data_type(),
        )),
    }
}

/// Reads a BLOB or TEXT column as bytes: Go writes JSON as BLOB, TypeScript
/// as TEXT.
fn bytes(value: ValueRef<'_>) -> rusqlite::Result<Vec<u8>> {
    match value {
        ValueRef::Blob(b) | ValueRef::Text(b) => Ok(b.to_vec()),
        other => Err(rusqlite::Error::InvalidColumnType(
            0,
            "bytes".into(),
            other.data_type(),
        )),
    }
}

impl SqliteStore {
    /// Creates the schema (in WAL mode) and the log's metadata row if absent,
    /// then validates the log. Existing entries and state are preserved;
    /// repeating it is harmless.
    ///
    /// A new log is a `sha256` log. It never creates a log under an ID the
    /// other hash already uses (`unsupported`).
    pub fn init(path: impl AsRef<Path>, log_id: &str) -> Result<()> {
        Self::connect(path.as_ref(), log_id, Some(LogHash::Sha256), true, true)?.close()
    }

    /// [`SqliteStore::init`] for a log of the hash `hash`: a `sha384` log
    /// gets its own `cll384_*` tables.
    pub fn init_with_hash(path: impl AsRef<Path>, log_id: &str, hash: LogHash) -> Result<()> {
        Self::connect(path.as_ref(), log_id, Some(hash), true, true)?.close()
    }

    /// Opens and validates an existing log without schema or data writes.
    /// The log's hash is read from the database: `sha256` logs live in the
    /// `cll_*` tables and `sha384` logs in the `cll384_*` tables. An ID in
    /// both (written by a release that did not know `cll384_*`) is
    /// `unsupported`: open one with [`SqliteStore::open_with_hash`].
    pub fn open(path: impl AsRef<Path>, log_id: &str) -> Result<Self> {
        Self::connect(path.as_ref(), log_id, None, false, true)
    }

    /// [`SqliteStore::open`] for the log of the hash `hash` only. A log of
    /// the other hash alone under the same ID is `unsupported`, naming the
    /// hash found.
    pub fn open_with_hash(path: impl AsRef<Path>, log_id: &str, hash: LogHash) -> Result<Self> {
        Self::connect(path.as_ref(), log_id, Some(hash), false, true)
    }

    /// The log hash of the store's log.
    pub fn hash(&self) -> LogHash {
        self.hash
    }

    fn log(&self) -> Log<'_> {
        Log {
            id: &self.log_id,
            hash: self.hash,
        }
    }

    /// Opens an existing log, for reading and appending, without validating
    /// its complete state: it checks only the tables and the log's metadata
    /// row. Every operation still rejects as `corrupt` a malformed row it
    /// reads, but a gap or a bad old row it does not read goes unreported. The
    /// CLL state is still checked whenever `load_cll` or `commit_cll` reads it.
    pub fn open_unvalidated(path: impl AsRef<Path>, log_id: &str) -> Result<Self> {
        Self::connect(path.as_ref(), log_id, None, false, false)
    }

    fn connect(
        path: &Path,
        log_id: &str,
        want: Option<LogHash>,
        initialize: bool,
        validate: bool,
    ) -> Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(Error::invalid("database path is required"));
        }
        validate_identifier(log_id)?;
        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if initialize {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        let conn = Connection::open_with_flags(path, flags).map_err(classify)?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(classify)?;
        // A returned commit survives power loss; builds differ in the default
        // for WAL.
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL")
            .map_err(classify)?;
        let hash = sql::resolve_log(
            log_id,
            has_log(&conn, log_id, LogHash::Sha256)?,
            has_log(&conn, log_id, LogHash::Sha384)?,
            want,
            initialize,
        )?;
        if initialize {
            conn.pragma_update(None, "journal_mode", "WAL")
                .map_err(classify)?;
            conn.execute_batch(&sql::sql_for(hash, SCHEMA))
                .map_err(classify)?;
            conn.execute(
                &sql::sql_for(
                    hash,
                    "INSERT OR IGNORE INTO cll_meta(log_id,state) VALUES(?,?)",
                ),
                params![log_id, sql::metadata_json(&State::default())?],
            )
            .map_err(classify)?;
        }
        let store = Self {
            conn: Mutex::new(Some(conn)),
            owner: Owner::default(),
            log_id: log_id.to_owned(),
            hash,
        };
        store.read(|tx, log| {
            check_schema(tx, log)?;
            if validate {
                validate_entries(tx, log)?;
                load_state(tx, log).map(drop)
            } else {
                require_metadata(tx, log)
            }
        })?;
        Ok(store)
    }

    fn connection(&self) -> Result<MutexGuard<'_, Option<Connection>>> {
        self.owner.check_free()?;
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            return Err(Error::closed());
        }
        Ok(guard)
    }

    fn run<T>(
        &self,
        behavior: TransactionBehavior,
        operation: impl FnOnce(&Transaction<'_>, Log<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut guard = self.connection()?;
        let conn = guard.as_mut().ok_or_else(Error::closed)?;
        let tx = conn.transaction_with_behavior(behavior).map_err(classify)?;
        let value = operation(&tx, self.log())?;
        tx.commit().map_err(classify)?;
        Ok(value)
    }

    fn read<T>(&self, operation: impl FnOnce(&Transaction<'_>, Log<'_>) -> Result<T>) -> Result<T> {
        self.run(TransactionBehavior::Deferred, operation)
    }

    fn write<T>(
        &self,
        operation: impl FnOnce(&Transaction<'_>, Log<'_>) -> Result<T>,
    ) -> Result<T> {
        self.run(TransactionBehavior::Immediate, operation)
    }
}

/// Whether the hash's metadata table exists and holds the log.
fn has_log(conn: &Connection, log_id: &str, hash: LogHash) -> Result<bool> {
    let log = Log { id: log_id, hash };
    let table: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
            [log.sql("cll_meta")],
            |row| row.get(0),
        )
        .optional()
        .map_err(classify)?;
    if table.is_none() {
        return Ok(false);
    }
    conn.query_row(
        log.sql("SELECT 1 FROM cll_meta WHERE log_id=?").as_str(),
        [log_id],
        |_| Ok(()),
    )
    .optional()
    .map(|found| found.is_some())
    .map_err(classify)
}

/// Opening requires the log's four tables; their absence is uninitialized
/// durable state (`corrupt`), not an operational failure.
fn check_schema(tx: &Connection, log: Log<'_>) -> Result<()> {
    let present: i64 = tx
        .query_row(
            log.sql("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('cll_meta','cll_entries','cll_nodes','cll_witnesses')").as_str(),
            [],
            |row| row.get(0),
        )
        .map_err(classify)?;
    if present != 4 {
        return Err(Error::corrupt("missing CLL schema; call init"));
    }
    Ok(())
}

fn validate_entries(tx: &Connection, log: Log<'_>) -> Result<()> {
    let mut statement = tx
        .prepare(
            log.sql("SELECT seq,CASE typeof(value) WHEN 'blob' THEN length(value) ELSE -1 END,appended_at FROM cll_entries WHERE log_id=? ORDER BY seq").as_str(),
        )
        .map_err(classify)?;
    let mut rows = statement.query([log.id]).map_err(classify)?;
    let mut expected = 1u64;
    while let Some(row) = rows.next().map_err(classify)? {
        let seq: i64 = row.get(0).map_err(classify)?;
        let width: i64 = row.get(1).map_err(classify)?;
        let at: String = row.get(2).map_err(classify)?;
        sql::check_entry_row(expected, i128::from(seq), width, &at, log.hash)?;
        expected += 1;
    }
    Ok(())
}

fn witness_rows(tx: &Connection, log: Log<'_>) -> Result<Vec<WitnessRow>> {
    witness_rows_where(tx, log, None)
}

/// The witness rows of `log_id`, restricted to `witness_id` when given (served
/// by the primary key `(log_id, witness_id, checkpoint_size)`).
fn witness_rows_where(
    tx: &Connection,
    log: Log<'_>,
    witness_id: Option<&str>,
) -> Result<Vec<WitnessRow>> {
    // Two fixed statements, so the filtered one stays a plain primary-key range.
    let sql = if witness_id.is_some() {
        log.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=?1 AND witness_id=?2 ORDER BY checkpoint_size,witness_id")
    } else {
        log.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=?1 ORDER BY checkpoint_size,witness_id")
    };
    let mut statement = tx.prepare(&sql).map_err(classify)?;
    let params: Vec<&dyn rusqlite::ToSql> = match &witness_id {
        Some(id) => vec![&log.id, id],
        None => vec![&log.id],
    };
    let rows = statement
        .query_map(params.as_slice(), |row| {
            Ok(WitnessRow {
                witness_id: row.get(0)?,
                checkpoint_size: row.get(1)?,
                attempts: row.get(2)?,
                json: bytes(row.get_ref(3)?)?,
            })
        })
        .map_err(classify)?;
    rows.collect::<rusqlite::Result<_>>().map_err(classify)
}

fn metadata_row(tx: &Connection, log: Log<'_>) -> Result<Vec<u8>> {
    tx.query_row(
        log.sql("SELECT state FROM cll_meta WHERE log_id=?")
            .as_str(),
        [log.id],
        |row| bytes(row.get_ref(0)?),
    )
    .optional()
    .map_err(classify)?
    .ok_or_else(|| Error::corrupt("missing CLL metadata; call init"))
}

/// The log's metadata row exists. Its content is read, and rejected if
/// malformed, only by the operations that use it.
fn require_metadata(tx: &Connection, log: Log<'_>) -> Result<()> {
    tx.query_row(
        log.sql("SELECT 1 FROM cll_meta WHERE log_id=?").as_str(),
        [log.id],
        |_| Ok(()),
    )
    .optional()
    .map_err(classify)?
    .ok_or_else(|| Error::corrupt("missing CLL metadata; call init"))
}

fn load_state(tx: &Connection, log: Log<'_>) -> Result<State> {
    let metadata = metadata_row(tx, log)?;
    let mut statement = tx
        .prepare(
            log.sql("SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position")
                .as_str(),
        )
        .map_err(classify)?;
    let nodes = statement
        .query_map([log.id], |row| {
            Ok((row.get::<_, i64>(0)?, bytes(row.get_ref(1)?)?))
        })
        .map_err(classify)?
        .map(|row| row.map(|(position, node)| (u64::try_from(position).unwrap_or(u64::MAX), node)))
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(classify)?;
    sql::state_from_rows(log.hash, &metadata, nodes, &witness_rows(tx, log)?)
}

/// `corrupt` when a row holds `value`'s bytes as TEXT. A lookup by BLOB does
/// not match it, so an append would store the identity a second time. The
/// unique index serves the query.
fn refuse_text_value(tx: &Connection, log: Log<'_>, value: &[u8]) -> Result<()> {
    let found = tx
        .query_row(
            log.sql("SELECT 1 FROM cll_entries WHERE log_id=? AND value=CAST(? AS TEXT)")
                .as_str(),
            params![log.id, value],
            |_| Ok(()),
        )
        .optional()
        .map_err(classify)?;
    match found {
        Some(()) => Err(Error::corrupt("stored entry value is not binary")),
        None => Ok(()),
    }
}

fn find_entry(tx: &Connection, log: Log<'_>, value: &[u8]) -> Result<Option<Entry>> {
    refuse_text_value(tx, log, value)?;
    let row = tx
        .query_row(
            log.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?")
                .as_str(),
            params![log.id, value],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    entry_value(row.get_ref(1)?)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(classify)?;
    row.map(|(seq, value, at)| sql::entry_from_row(i128::from(seq), value, &at, log.hash))
        .transpose()
}

fn find_witness(
    tx: &Connection,
    log: Log<'_>,
    witness_id: &str,
    checkpoint_size: u64,
) -> Result<Option<WitnessState>> {
    let size = checkpoint_size.to_string();
    let row = tx
        .query_row(
            log.sql("SELECT attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?").as_str(),
            params![log.id, witness_id, size],
            |row| Ok((row.get::<_, i64>(0)?, bytes(row.get_ref(1)?)?)),
        )
        .optional()
        .map_err(classify)?;
    row.map(|(attempts, json)| {
        sql::witness_from_row(
            &WitnessRow {
                witness_id: witness_id.to_owned(),
                checkpoint_size: size.clone(),
                attempts,
                json,
            },
            log.hash,
        )
    })
    .transpose()
}

fn append_in(tx: &Connection, log: Log<'_>, input: &AppendInput) -> Result<AppendResult> {
    engine::validate_append(input, log.hash)?;
    if let Some(entry) = find_entry(tx, log, &input.value)? {
        return Ok(AppendResult {
            entry,
            outcome: AppendOutcome::Idempotent,
        });
    }
    // The next seq comes from the entry rows, never the MMR size.
    let last: Option<i64> = tx
        .query_row(
            log.sql("SELECT MAX(seq) FROM cll_entries WHERE log_id=?")
                .as_str(),
            [log.id],
            |row| row.get(0),
        )
        .map_err(classify)?;
    let seq = sql::entry_count(last.map(i128::from))? + 1;
    if seq > super::MAX_PORTABLE_INTEGER {
        return Err(Error::invalid("entry sequence exceeds the portable range"));
    }
    tx.execute(
        log.sql("INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)")
            .as_str(),
        params![
            log.id,
            seq as i64,
            input.value,
            input.appended_at.to_iso_string()?
        ],
    )
    .map_err(classify)?;
    Ok(AppendResult {
        entry: Entry {
            seq,
            value: input.value.clone(),
            appended_at: input.appended_at,
        },
        outcome: AppendOutcome::Inserted,
    })
}

/// The stored state of the log, whose node 0 is in `nodes`: it names the leaf
/// format of a log in the newer one, once the trigger that guards it exists.
fn state_metadata(
    tx: &Connection,
    log: Log<'_>,
    state: &State,
    nodes: &[Vec<u8>],
) -> Result<Vec<u8>> {
    if log.hash == LogHash::Sha256 && !nodes.is_empty() {
        let first = tx
            .query_row(
                "SELECT value FROM cll_entries WHERE log_id=? AND seq=1",
                [log.id],
                |row| entry_value(row.get_ref(0)?),
            )
            .optional()
            .map_err(classify)?;
        if engine::in_newer_leaf_format(nodes, first.as_deref()) {
            tx.execute_batch(LEAF_TRIGGER).map_err(classify)?;
            return sql::metadata_json_with_leaf(state);
        }
    }
    sql::metadata_json(state)
}

fn commit_cll_in(
    tx: &Connection,
    log: Log<'_>,
    expected_size: u64,
    expected_checkpoint: Option<&[u8]>,
    next: &State,
) -> Result<()> {
    let current = load_state(tx, log)?;
    let updated = engine::apply_cll(&current, expected_size, expected_checkpoint, next)?;
    tx.execute(
        log.sql("UPDATE cll_meta SET state=? WHERE log_id=?")
            .as_str(),
        params![state_metadata(tx, log, &updated, &updated.nodes)?, log.id],
    )
    .map_err(classify)?;
    let (nodes, witnesses) = sql::added_rows(&current, &updated);
    for (offset, node) in nodes.iter().enumerate() {
        tx.execute(
            log.sql("INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)")
                .as_str(),
            params![log.id, (current.nodes.len() + offset) as i64, node],
        )
        .map_err(classify)?;
    }
    for row in witnesses {
        tx.execute(
            log.sql("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)").as_str(),
            params![
                log.id,
                row.witness_id,
                row.checkpoint_size.to_string(),
                row.attempts,
                sql::witness_json(row)?
            ],
        )
        .map_err(classify)?;
    }
    Ok(())
}

/// Sequences are dense, so the last one is the count, and the primary key
/// answers it without a scan.
impl EntryCounter for SqliteStore {
    fn entry_count(&self) -> Result<u64> {
        self.read(|tx, log| {
            let last: Option<i64> = tx
                .query_row(
                    log.sql("SELECT MAX(seq) FROM cll_entries WHERE log_id=?")
                        .as_str(),
                    [log.id],
                    |row| row.get(0),
                )
                .map_err(classify)?;
            sql::entry_count(last.map(i128::from))
        })
    }
}

impl EntrySource for SqliteStore {
    fn scan_entries(&self, after_seq: u64, limit: usize) -> Result<Vec<Entry>> {
        self.read(|tx, log| {
            engine::validate_scan(after_seq, limit)?;
            let mut statement = tx
                .prepare(log.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?").as_str())
                .map_err(classify)?;
            let rows = statement
                .query_map(params![log.id, after_seq as i64, limit as i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        entry_value(row.get_ref(1)?)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(classify)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(classify)?;
            rows.into_iter()
                .map(|(seq, value, at)| sql::entry_from_row(i128::from(seq), value, &at, log.hash))
                .collect()
        })
    }
}

impl EntryStore for SqliteStore {
    fn append(&self, input: &AppendInput) -> Result<AppendResult> {
        self.write(|tx, log| append_in(tx, log, input))
    }

    fn get_entry(&self, value: &[u8]) -> Result<Entry> {
        self.read(|tx, log| {
            engine::validate_entry_value(value, log.hash)?;
            find_entry(tx, log, value)?.ok_or_else(|| Error::not_found("no entry holds this value"))
        })
    }
}

impl CheckpointStateStore for SqliteStore {
    fn defaults_to_mmr01(&self) -> bool {
        true
    }

    fn load_cll(&self) -> Result<State> {
        self.read(|tx, log| load_state(tx, log))
    }

    fn commit_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        next: &State,
    ) -> Result<()> {
        self.write(|tx, log| commit_cll_in(tx, log, expected_size, expected_checkpoint, next))
    }

    /// Reads the metadata row and the rows for the keys in `update` only, so
    /// its cost does not grow with the log's history.
    fn append_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        update: &StateAppend,
    ) -> Result<()> {
        self.write(|tx, log| {
            Self::append_cll_in(tx, log, expected_size, expected_checkpoint, update)
        })
    }
}

impl SqliteStore {
    fn append_cll_in(
        tx: &Connection,
        log: Log<'_>,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        update: &StateAppend,
    ) -> Result<()> {
        let current = sql::header_from_metadata(&metadata_row(tx, log)?, log.hash)?;
        let last: Option<i64> = tx
            .query_row(
                log.sql("SELECT MAX(position) FROM cll_nodes WHERE log_id=?")
                    .as_str(),
                [log.id],
                |row| row.get(0),
            )
            .map_err(classify)?;
        engine::check_header(&current, last.map(|last| last as u64))?;
        let next = engine::apply_append(&current, expected_size, expected_checkpoint, update)?;
        let node0: Option<Vec<u8>> = tx
            .query_row(
                log.sql("SELECT node FROM cll_nodes WHERE log_id=? AND position=0")
                    .as_str(),
                [log.id],
                |row| bytes(row.get_ref(0)?),
            )
            .optional()
            .map_err(classify)?
            .or_else(|| update.nodes.first().cloned());
        let metadata = state_metadata(tx, log, &next, node0.as_slice())?;
        let mut added = Vec::new();
        for row in &update.witnesses {
            let stored = find_witness(tx, log, &row.witness_id, row.checkpoint_size)?;
            if engine::merge_witness(stored.as_ref(), row)? {
                added.push(engine::stamp_witness(row));
            }
        }
        tx.execute(
            log.sql("UPDATE cll_meta SET state=? WHERE log_id=?")
                .as_str(),
            params![metadata, log.id],
        )
        .map_err(classify)?;
        for (offset, node) in update.nodes.iter().enumerate() {
            tx.execute(
                log.sql("INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)")
                    .as_str(),
                params![log.id, (current.size + offset as u64) as i64, node],
            )
            .map_err(classify)?;
        }
        for row in &added {
            tx.execute(
                log.sql("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)").as_str(),
                params![
                    log.id,
                    row.witness_id,
                    row.checkpoint_size.to_string(),
                    row.attempts,
                    sql::witness_json(row)?
                ],
            )
            .map_err(classify)?;
        }
        Ok(())
    }
}

impl WitnessStateStore for SqliteStore {
    fn pending_witnesses(&self, now: Timestamp, limit: usize) -> Result<Vec<WitnessState>> {
        self.read(|tx, log| {
            engine::validate_pending_query(now, limit)?;
            let rows = sql::witnesses_from_rows(&witness_rows(tx, log)?, log.hash)?;
            engine::pending_witnesses(&rows, now, limit)
        })
    }

    fn pending_witnesses_for(
        &self,
        witness_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<WitnessState>> {
        self.read(|tx, log| {
            engine::validate_pending_query_for(witness_id, now, limit)?;
            let rows = sql::witnesses_from_rows(
                &witness_rows_where(tx, log, Some(witness_id))?,
                log.hash,
            )?;
            engine::pending_witnesses_for(&rows, witness_id, now, limit)
        })
    }

    fn get_witness(&self, witness_id: &str, checkpoint_size: u64) -> Result<Option<WitnessState>> {
        self.read(|tx, log| {
            engine::validate_witness_key(witness_id, checkpoint_size)?;
            find_witness(tx, log, witness_id, checkpoint_size)
        })
    }

    fn commit_witness(&self, expected_attempts: u32, next: &WitnessState) -> Result<()> {
        let next = &engine::stamp_witness(next);
        self.write(|tx, log| {
            engine::validate_witness(next, log.hash, ErrorCode::Invalid)?;
            let stored = find_witness(tx, log, &next.witness_id, next.checkpoint_size)?;
            let updated = engine::apply_witness(stored.as_ref(), expected_attempts, next, log.hash)?;
            let changed = tx
                .execute(
                    log.sql("UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?").as_str(),
                    params![
                        updated.attempts,
                        sql::witness_json(&updated)?,
                        log.id,
                        updated.witness_id,
                        updated.checkpoint_size.to_string(),
                        expected_attempts
                    ],
                )
                .map_err(classify)?;
            if changed != 1 {
                return Err(Error::contention("witness compare-and-set failed"));
            }
            Ok(())
        })
    }
}

/// A [`LogTransaction`] on a [`SqliteStore`], begun with `BEGIN IMMEDIATE`,
/// which locks the whole database file against other writers.
/// It holds the handle until it ends, and stays on the thread that began it.
#[derive(Debug)]
pub struct SqliteTransaction<'a> {
    store: &'a SqliteStore,
    /// `None` once the transaction has ended.
    guard: Option<MutexGuard<'a, Option<Connection>>>,
    failed: bool,
}

impl Transactional for SqliteStore {
    type Transaction<'a> = SqliteTransaction<'a>;

    fn transaction(&self) -> Result<SqliteTransaction<'_>> {
        let guard = self.connection()?;
        let conn = guard.as_ref().ok_or_else(Error::closed)?;
        conn.execute_batch("BEGIN IMMEDIATE").map_err(classify)?;
        self.owner.claim();
        let mut transaction = SqliteTransaction {
            store: self,
            guard: Some(guard),
            failed: false,
        };
        // Dropping the transaction on failure rolls it back.
        transaction.operation(require_metadata)?;
        Ok(transaction)
    }
}

impl SqliteTransaction<'_> {
    /// The transaction's connection, for the application's own writes to the
    /// same database; `invalid` once the transaction has ended.
    ///
    /// The backend does not watch these statements. Run only statements a
    /// rollback undoes (never `COMMIT` or `ROLLBACK`), do not change the
    /// connection's settings, and let a failed statement roll the transaction
    /// back instead of continuing.
    pub fn connection(&self) -> Result<&Connection> {
        self.guard
            .as_ref()
            .and_then(|guard| guard.as_ref())
            .ok_or_else(txn::ended)
    }

    fn operation<T>(
        &mut self,
        operation: impl FnOnce(&Connection, Log<'_>) -> Result<T>,
    ) -> Result<T> {
        let conn = self.connection()?;
        let result = txn::check(self.failed, || Ok(!conn.is_autocommit()))
            .and_then(|()| operation(conn, self.store.log()));
        self.failed |= result.is_err();
        result
    }

    /// Rolls back what is still open and releases the handle. A connection
    /// that stays inside the transaction after a failed `ROLLBACK` is closed,
    /// which discards the transaction, and the handle is then `closed`.
    fn end(&mut self) -> Result<()> {
        let mut guard = self.guard.take().ok_or_else(txn::ended)?;
        let mut rolled_back = Ok(());
        let mut stuck = false;
        if let Some(conn) = guard.as_ref().filter(|conn| !conn.is_autocommit()) {
            rolled_back = conn.execute_batch("ROLLBACK").map_err(classify);
            stuck = !conn.is_autocommit();
        }
        if stuck {
            drop(guard.take());
        }
        self.store.owner.release();
        rolled_back
    }
}

impl LogTransaction for SqliteTransaction<'_> {
    fn append(&mut self, input: &AppendInput) -> Result<AppendResult> {
        self.operation(|tx, log| append_in(tx, log, input))
    }

    fn commit_cll(
        &mut self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        next: &State,
    ) -> Result<()> {
        self.operation(|tx, log| commit_cll_in(tx, log, expected_size, expected_checkpoint, next))
    }

    fn commit(&mut self) -> Result<()> {
        let committed = self.operation(|tx, _| tx.execute_batch("COMMIT").map_err(classify));
        if self.guard.is_none() {
            return committed;
        }
        let ended = self.end();
        committed.and(ended)
    }

    fn rollback(&mut self) -> Result<()> {
        self.end()
    }
}

impl Drop for SqliteTransaction<'_> {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

impl Backend for SqliteStore {
    /// Closes the connection. Repeating it succeeds.
    fn close(&self) -> Result<()> {
        self.owner.check_free()?;
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        match guard.take() {
            Some(conn) => conn.close().map_err(|(_, error)| classify(error)),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::CheckpointState;
    use rusqlite::ffi;
    use std::ffi::{c_char, c_int, c_void, CStr};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    /// An authorizer that refuses `ROLLBACK`.
    unsafe extern "C" fn deny_rollback(
        _: *mut c_void,
        action: c_int,
        argument: *const c_char,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
    ) -> c_int {
        // SAFETY: SQLite passes a NUL-terminated operation name for
        // SQLITE_TRANSACTION.
        if action == ffi::SQLITE_TRANSACTION
            && unsafe { CStr::from_ptr(argument) }.to_bytes() == b"ROLLBACK"
        {
            ffi::SQLITE_DENY
        } else {
            ffi::SQLITE_OK
        }
    }

    /// One cut: a leaf, a checkpoint at the new size and two witness rows.
    fn cut(store: &SqliteStore, leaves: u64) {
        let size = crate::mmr::node_count(leaves);
        let before = crate::mmr::node_count(leaves - 1);
        let checkpoint = |size: u64, indexed_seq: u64| CheckpointState {
            bytes: vec![size as u8; 8],
            size,
            indexed_seq,
            peaks: vec![vec![9; 32]],
        };
        let held = (leaves > 1).then(|| checkpoint(before, leaves - 1).bytes);
        let update = StateAppend {
            nodes: (before..size).map(|i| vec![i as u8; 32]).collect(),
            indexed_seq: leaves,
            checkpoint: Some(checkpoint(size, leaves)),
            witnesses: ["a", "b"]
                .map(|id| WitnessState {
                    witness_id: id.into(),
                    checkpoint_size: size,
                    checkpoint: b"checkpoint".to_vec(),
                    attempts: 0,
                    next_attempt_at: Timestamp::from_unix_millis(0),
                    receipt: None,
                    permanent: false,
                    last_error: None,
                    marks: Default::default(),
                })
                .to_vec(),
            ..StateAppend::default()
        };
        store.append_cll(before, held.as_deref(), &update).unwrap();
    }

    /// The cost of a commit does not grow with history: the last cuts of a
    /// log many times longer run about as many SQLite instructions as those of
    /// a short one. The full-state read this replaced grew linearly. Counting
    /// instructions does not depend on how busy the machine is.
    #[test]
    fn append_cll_cost_does_not_grow_with_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "cuts").unwrap();
        let store = SqliteStore::open(&path, "cuts").unwrap();
        let instructions = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&instructions);
        store
            .conn
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .progress_handler(
                1,
                Some(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .unwrap();
        let mut leaves = 0;
        // Extends the log by `cuts` and returns the instructions run.
        let mut run = |cuts: u64| {
            let started = instructions.load(Ordering::Relaxed);
            for _ in 0..cuts {
                leaves += 1;
                cut(&store, leaves);
            }
            instructions.load(Ordering::Relaxed) - started
        };
        run(100);
        let short = run(20);
        run(1_000);
        let long = run(20);
        assert!(short > 0);
        assert!(
            long < short * 2,
            "20 cuts ran {short} instructions early in the log and {long} after 1,000 more"
        );
    }

    #[test]
    fn a_failed_rollback_closes_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.sqlite");
        SqliteStore::init(&path, "log").unwrap();
        let store = SqliteStore::open(&path, "log").unwrap();
        let mut transaction = store.transaction().unwrap();
        let input = AppendInput {
            value: vec![1; 32],
            appended_at: Timestamp::parse("2026-09-01T12:00:00.000Z").unwrap(),
        };
        transaction.append(&input).unwrap();
        // SAFETY: the connection is open and the callback uses no user data.
        unsafe {
            ffi::sqlite3_set_authorizer(
                transaction.connection().unwrap().handle(),
                Some(deny_rollback),
                std::ptr::null_mut(),
            );
        }
        assert!(transaction.rollback().is_err());
        drop(transaction);
        assert_eq!(store.load_cll().unwrap_err().code(), ErrorCode::Closed,);
        // Nothing was written, and the write lock is free.
        let other = SqliteStore::open(&path, "log").unwrap();
        assert_eq!(other.entry_count().unwrap(), 0);
        other.append(&input).unwrap();
    }
}

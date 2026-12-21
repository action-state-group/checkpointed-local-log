//! The MySQL 8 backend (Cargo feature `mysql`): the shared relational schema
//! of docs/backend-contract.md, byte-for-byte the DDL Go, TypeScript and
//! Python use, so any of them opens a log another wrote.
//!
//! [`MysqlStore::init`] creates the tables and the log's metadata row and is
//! idempotent (MySQL DDL is not transactional, so it may be retried after a
//! partial failure). [`MysqlStore::open`] requires both and never creates
//! them. Both refuse as `corrupt` a `cll_*` table that is not on InnoDB. Writers serialize per log by locking its `cll_meta` row with
//! `SELECT ... FOR UPDATE`; `commitWitness` relies on its attempts
//! compare-and-set instead. A duplicate key, lock wait timeout or deadlock
//! is `contention`.
//!
//! [`MysqlStore`] is [`Transactional`]: [`MysqlTransaction`] commits the
//! application's rows together with the log.
//!
//! The target is a `mysql://user:password@host:port/database` URL.

/// The driver whose transaction [`MysqlTransaction::connection`] returns. Its
/// major version is part of this crate's public API.
pub use ::mysql;

use super::engine;
use super::sql::{self, WitnessRow};
use super::txn::{self, Owner};
use super::{
    validate_identifier, AppendInput, AppendOutcome, AppendResult, Backend, CheckpointStateStore,
    Entry, EntryCounter, EntrySource, EntryStore, Error, ErrorCode, LogTransaction, Result, State,
    StateAppend, Timestamp, Transactional, WitnessState, WitnessStateStore,
};
use ::mysql::consts::CapabilityFlags;
use ::mysql::prelude::FromRow;
use ::mysql::prelude::Queryable;
use ::mysql::{
    AccessMode, IsolationLevel, Opts, OptsBuilder, Params, Pool, PoolConstraints, PoolOpts, Row,
    TxOpts,
};
use std::sync::{RwLock, RwLockWriteGuard};

/// The shared MySQL DDL (docs/backend-contract.md, "Relational schema"), one
/// statement per element.
pub const SCHEMA: [&str; 4] = [
    "CREATE TABLE IF NOT EXISTS cll_meta (
  log_id VARCHAR(191) PRIMARY KEY,
  state LONGBLOB NOT NULL
) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) NOT NULL,
  seq BIGINT UNSIGNED NOT NULL,
  value BINARY(32) NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE KEY uq_cll_entry(log_id, value)
) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) NOT NULL,
  position BIGINT UNSIGNED NOT NULL,
  node BINARY(32) NOT NULL,
  PRIMARY KEY(log_id, position)
) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) NOT NULL,
  witness_id VARCHAR(191) NOT NULL,
  checkpoint_size VARCHAR(32) NOT NULL,
  attempts INT UNSIGNED NOT NULL,
  witness LONGBLOB NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
) ENGINE=InnoDB",
];

/// The most connections one handle opens.
const MAX_CONNECTIONS: usize = 8;

/// A [`Backend`] over one log in a MySQL 8 database. The handle owns a small
/// connection pool and can be shared across threads.
#[derive(Debug)]
pub struct MysqlStore {
    pool: RwLock<Option<Pool>>,
    owner: Owner,
    log_id: String,
}

fn classify(error: ::mysql::Error) -> Error {
    let code = match &error {
        ::mysql::Error::MySqlError(e) if matches!(e.code, 1062 | 1205 | 1213) => {
            ErrorCode::Contention
        }
        // ER_NO_SUCH_TABLE, ER_BAD_FIELD_ERROR: the cll_* tables are missing
        // or have an incompatible shape.
        ::mysql::Error::MySqlError(e) if matches!(e.code, 1146 | 1054) => ErrorCode::Corrupt,
        _ => ErrorCode::Storage,
    };
    Error::with_source(code, "MySQL", error)
}

fn connect(url: &str, log_id: &str) -> Result<Pool> {
    validate_identifier(log_id)?;
    let opts =
        Opts::from_url(url).map_err(|e| Error::with_source(ErrorCode::Invalid, "MySQL URL", e))?;
    let constraints = PoolConstraints::new(0, MAX_CONNECTIONS).expect("0 <= max");
    // These replace the URL's pool options, so a returned connection is always
    // reset and no session setting outlives its use.
    let opts = OptsBuilder::from_opts(opts)
        .pool_opts(PoolOpts::default().with_constraints(constraints))
        // Report matched rather than changed rows, so a witness commit that
        // rewrites an identical row is not mistaken for a lost CAS.
        .additional_capabilities(CapabilityFlags::CLIENT_FOUND_ROWS);
    Pool::new(opts).map_err(classify)
}

impl MysqlStore {
    /// Creates the schema and the log's metadata row if absent, then
    /// validates the log. Existing records are preserved.
    pub fn init(url: &str, log_id: &str) -> Result<()> {
        let pool = connect(url, log_id)?;
        let mut conn = pool.get_conn().map_err(classify)?;
        refuse_sha384(&mut conn, log_id)?;
        provision(&mut conn, log_id, &SCHEMA)?;
        drop(conn);
        Self::checked(pool, log_id, true)?.close()
    }

    /// Opens and validates an existing log without DDL or data writes.
    /// Reads need only SELECT; writes need the matching grants.
    pub fn open(url: &str, log_id: &str) -> Result<Self> {
        Self::checked(connect(url, log_id)?, log_id, true)
    }

    /// Opens an existing log, for reading and appending, without validating
    /// its complete state: it checks only the tables, their engine and the
    /// log's metadata row. Every operation still rejects as `corrupt` a malformed row it
    /// reads, but a gap or a bad old row it does not read goes unreported. The
    /// CLL state is still checked whenever `load_cll` or `commit_cll` reads it.
    pub fn open_unvalidated(url: &str, log_id: &str) -> Result<Self> {
        Self::checked(connect(url, log_id)?, log_id, false)
    }

    fn checked(pool: Pool, log_id: &str, validate: bool) -> Result<Self> {
        let store = Self {
            pool: RwLock::new(Some(pool)),
            owner: Owner::default(),
            log_id: log_id.to_owned(),
        };
        store.read(refuse_sha384)?;
        store.read(|conn, _| check_schema(conn, true))?;
        if validate {
            store.read(validate_entries)?;
            store.load_cll()?;
        } else {
            store.read(|conn, log_id| metadata(conn, log_id).map(drop))?;
        }
        Ok(store)
    }

    fn pool(&self) -> Result<std::sync::RwLockReadGuard<'_, Option<Pool>>> {
        self.owner.check_free()?;
        let guard = self.pool.read().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            return Err(Error::closed());
        }
        Ok(guard)
    }

    /// Runs `operation` on a pooled connection outside a transaction.
    fn read<T>(
        &self,
        operation: impl FnOnce(&mut ::mysql::PooledConn, &str) -> Result<T>,
    ) -> Result<T> {
        let guard = self.pool()?;
        let pool = guard.as_ref().ok_or_else(Error::closed)?;
        let mut conn = pool.get_conn().map_err(classify)?;
        operation(&mut conn, &self.log_id)
    }

    /// Runs `operation` in a transaction, committing on success. Dropping an
    /// uncommitted transaction rolls it back.
    fn run<T>(
        &self,
        options: TxOpts,
        operation: impl FnOnce(&mut ::mysql::Transaction<'static>, &str) -> Result<T>,
    ) -> Result<T> {
        let guard = self.pool()?;
        let pool = guard.as_ref().ok_or_else(Error::closed)?;
        let mut tx = pool.start_transaction(options).map_err(classify)?;
        let value = operation(&mut tx, &self.log_id)?;
        tx.commit().map_err(classify)?;
        Ok(value)
    }

    fn write<T>(
        &self,
        operation: impl FnOnce(&mut ::mysql::Transaction<'static>, &str) -> Result<T>,
    ) -> Result<T> {
        self.run(TxOpts::default(), operation)
    }
}

/// Runs a query and converts every row. A row whose values do not convert to
/// the expected types is durable data of the wrong shape: `corrupt`.
fn all<T: FromRow>(
    conn: &mut impl Queryable,
    query: &str,
    params: impl Into<Params>,
) -> Result<Vec<T>> {
    let rows: Vec<Row> = conn.exec(query, params).map_err(classify)?;
    rows.into_iter().map(convert).collect()
}

/// Like [`all`], for at most one row.
fn first<T: FromRow>(
    conn: &mut impl Queryable,
    query: &str,
    params: impl Into<Params>,
) -> Result<Option<T>> {
    conn.exec_first::<Row, _, _>(query, params)
        .map_err(classify)?
        .map(convert)
        .transpose()
}

fn convert<T: FromRow>(row: Row) -> Result<T> {
    ::mysql::from_row_opt(row)
        .map_err(|e| Error::corrupt(format!("stored row has unexpected column types: {e:?}")))
}

/// Refuses a `cll_*` table that is not on InnoDB, whose transactions and
/// `REPEATABLE READ` snapshots the backend relies on. `require_all` also
/// refuses a missing table: uninitialized durable state, not an operational
/// failure.
fn check_schema(conn: &mut impl Queryable, require_all: bool) -> Result<()> {
    const TABLES: [&str; 4] = ["cll_meta", "cll_entries", "cll_nodes", "cll_witnesses"];
    let rows: Vec<(String, Option<String>)> = all(
        conn,
        "SELECT table_name,engine FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN (?,?,?,?)",
        (TABLES[0], TABLES[1], TABLES[2], TABLES[3]),
    )?;
    let mut found = Vec::new();
    for (name, engine) in rows {
        // `None` for a view.
        if engine.as_deref() != Some("InnoDB") {
            let engine = engine.as_deref().unwrap_or("none");
            return Err(Error::corrupt(format!(
                "table {name} has engine {engine}, not InnoDB"
            )));
        }
        found.push(name.to_lowercase());
    }
    match TABLES
        .iter()
        .find(|table| !found.iter().any(|name| name == *table))
    {
        Some(table) if require_all => {
            Err(Error::corrupt(format!("missing table {table}; call init")))
        }
        _ => Ok(()),
    }
}

/// A log kept in the `cll384_*` tables is a SHA-384 log, which this crate does
/// not build: `unsupported`, naming the hash, before anything is written. A log
/// ID that `cll_meta` also holds is the SHA-256 log, as before.
fn refuse_sha384(conn: &mut impl Queryable, log_id: &str) -> Result<()> {
    let mut holds = |table: &str| -> Result<bool> {
        let tables: Option<u64> = first(
            conn,
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?",
            (table,),
        )?;
        if tables.unwrap_or(0) == 0 {
            return Ok(false);
        }
        let rows: Option<u64> = first(
            conn,
            &format!("SELECT COUNT(*) FROM {table} WHERE log_id=?"),
            (log_id,),
        )?;
        Ok(rows.unwrap_or(0) > 0)
    };
    if holds("cll384_meta")? && !holds("cll_meta")? {
        return Err(sql::sha384_log(log_id));
    }
    Ok(())
}

/// Creates the missing tables and the log's metadata row. A table of another
/// engine is refused before any is created.
fn provision(conn: &mut impl Queryable, log_id: &str, schema: &[&str]) -> Result<()> {
    check_schema(conn, false)?;
    for statement in schema {
        conn.query_drop(statement).map_err(classify)?;
    }
    check_schema(conn, true)?;
    conn.exec_drop(
        "INSERT IGNORE INTO cll_meta(log_id,state) VALUES(?,?)",
        (log_id, sql::metadata_json(&State::default())?),
    )
    .map_err(classify)
}

fn lock_metadata(tx: &mut impl Queryable, log_id: &str) -> Result<Vec<u8>> {
    first::<Vec<u8>>(
        tx,
        "SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE",
        (log_id,),
    )?
    .ok_or_else(|| Error::corrupt("missing CLL metadata; call init"))
}

fn validate_entries(conn: &mut impl Queryable, log_id: &str) -> Result<()> {
    let rows: Vec<(u64, i64, String)> = all(
        conn,
        "SELECT seq,OCTET_LENGTH(value),appended_at FROM cll_entries WHERE log_id=? ORDER BY seq",
        (log_id,),
    )?;
    for (expected, (seq, width, at)) in (1u64..).zip(rows) {
        sql::check_entry_row(expected, i128::from(seq), width, &at)?;
    }
    Ok(())
}

fn witness_rows(conn: &mut impl Queryable, log_id: &str) -> Result<Vec<WitnessRow>> {
    let rows: Vec<(String, String, i64, Vec<u8>)> = all(
        conn,
        "SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id",
        (log_id,),
    )?;
    Ok(witness_row_values(rows))
}

/// The rows of one witness, served by the primary key
/// `(log_id, witness_id, checkpoint_size)`.
fn witness_rows_for(
    conn: &mut impl Queryable,
    log_id: &str,
    witness_id: &str,
) -> Result<Vec<WitnessRow>> {
    let rows: Vec<(String, String, i64, Vec<u8>)> = all(
        conn,
        "SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? ORDER BY checkpoint_size,witness_id",
        (log_id, witness_id),
    )?;
    Ok(witness_row_values(rows))
}

fn witness_row_values(rows: Vec<(String, String, i64, Vec<u8>)>) -> Vec<WitnessRow> {
    rows.into_iter()
        .map(|(witness_id, checkpoint_size, attempts, json)| WitnessRow {
            witness_id,
            checkpoint_size,
            attempts,
            json,
        })
        .collect()
}

fn metadata(conn: &mut impl Queryable, log_id: &str) -> Result<Vec<u8>> {
    first::<Vec<u8>>(conn, "SELECT state FROM cll_meta WHERE log_id=?", (log_id,))?
        .ok_or_else(|| Error::corrupt("missing CLL metadata; call init"))
}

fn load_state(conn: &mut impl Queryable, log_id: &str, locked: Option<Vec<u8>>) -> Result<State> {
    let metadata = match locked {
        Some(locked) => locked,
        None => metadata(conn, log_id)?,
    };
    let nodes: Vec<(u64, Vec<u8>)> = all(
        conn,
        "SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position",
        (log_id,),
    )?;
    sql::state_from_rows(&metadata, nodes, &witness_rows(conn, log_id)?)
}

fn find_entry(conn: &mut impl Queryable, log_id: &str, value: &[u8]) -> Result<Option<Entry>> {
    first::<(u64, Vec<u8>, String)>(
        conn,
        "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?",
        (log_id, value),
    )?
    .map(|(seq, value, at)| sql::entry_from_row(i128::from(seq), value, &at))
    .transpose()
}

fn find_witness(
    conn: &mut impl Queryable,
    log_id: &str,
    witness_id: &str,
    checkpoint_size: u64,
) -> Result<Option<WitnessState>> {
    let size = checkpoint_size.to_string();
    first::<(i64, Vec<u8>)>(
        conn,
        "SELECT attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?",
        (log_id, witness_id, &size),
    )?
    .map(|(attempts, json)| {
        sql::witness_from_row(&WitnessRow {
            witness_id: witness_id.to_owned(),
            checkpoint_size: size.clone(),
            attempts,
            json,
        })
    })
    .transpose()
}

fn append_in(tx: &mut impl Queryable, log_id: &str, input: &AppendInput) -> Result<AppendResult> {
    engine::validate_append(input)?;
    lock_metadata(tx, log_id)?;
    if let Some(entry) = find_entry(tx, log_id, &input.value)? {
        return Ok(AppendResult {
            entry,
            outcome: AppendOutcome::Idempotent,
        });
    }
    // The next seq comes from the entry rows, never the MMR size.
    let last: Option<u64> = first::<Option<u64>>(
        tx,
        "SELECT MAX(seq) FROM cll_entries WHERE log_id=?",
        (log_id,),
    )?
    .flatten();
    let seq = sql::entry_count(last.map(i128::from))? + 1;
    if seq > super::MAX_PORTABLE_INTEGER {
        return Err(Error::invalid("entry sequence exceeds the portable range"));
    }
    tx.exec_drop(
        "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)",
        (
            log_id,
            seq,
            &input.value,
            input.appended_at.to_iso_string()?,
        ),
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

fn commit_cll_in(
    tx: &mut impl Queryable,
    log_id: &str,
    expected_size: u64,
    expected_checkpoint: Option<&[u8]>,
    next: &State,
) -> Result<()> {
    let metadata = lock_metadata(tx, log_id)?;
    let current = load_state(tx, log_id, Some(metadata))?;
    let updated = engine::apply_cll(&current, expected_size, expected_checkpoint, next)?;
    tx.exec_drop(
        "UPDATE cll_meta SET state=? WHERE log_id=?",
        (sql::metadata_json(&updated)?, log_id),
    )
    .map_err(classify)?;
    let (nodes, witnesses) = sql::added_rows(&current, &updated);
    for (offset, node) in nodes.iter().enumerate() {
        tx.exec_drop(
            "INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)",
            (log_id, (current.nodes.len() + offset) as u64, node),
        )
        .map_err(classify)?;
    }
    for row in witnesses {
        tx.exec_drop(
            "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)",
            (
                log_id,
                &row.witness_id,
                row.checkpoint_size.to_string(),
                row.attempts,
                sql::witness_json(row)?,
            ),
        )
        .map_err(classify)?;
    }
    Ok(())
}

/// Sequences are dense, so the last one is the count, and the primary key
/// answers it without a scan.
impl EntryCounter for MysqlStore {
    fn entry_count(&self) -> Result<u64> {
        self.read(|conn, log_id| {
            let last: Option<u64> = first::<Option<u64>>(
                conn,
                "SELECT MAX(seq) FROM cll_entries WHERE log_id=?",
                (log_id,),
            )?
            .flatten();
            sql::entry_count(last.map(i128::from))
        })
    }
}

impl EntrySource for MysqlStore {
    fn scan_entries(&self, after_seq: u64, limit: usize) -> Result<Vec<Entry>> {
        self.read(|conn, log_id| {
            engine::validate_scan(after_seq, limit)?;
            let rows: Vec<(u64, Vec<u8>, String)> = all(
                conn,
                "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?",
                (log_id, after_seq, limit as u64),
            )?;
            rows.into_iter()
                .map(|(seq, value, at)| sql::entry_from_row(i128::from(seq), value, &at))
                .collect()
        })
    }
}

impl EntryStore for MysqlStore {
    fn append(&self, input: &AppendInput) -> Result<AppendResult> {
        self.write(|tx, log_id| append_in(tx, log_id, input))
    }

    fn get_entry(&self, value: &[u8]) -> Result<Entry> {
        self.read(|conn, log_id| {
            engine::validate_entry_value(value)?;
            find_entry(conn, log_id, value)?
                .ok_or_else(|| Error::not_found("no entry holds this value"))
        })
    }
}

impl CheckpointStateStore for MysqlStore {
    /// Reads metadata, nodes and witness rows in one consistent read-only
    /// snapshot; never reads entries.
    fn load_cll(&self) -> Result<State> {
        let options = TxOpts::default()
            .set_isolation_level(Some(IsolationLevel::RepeatableRead))
            .set_access_mode(Some(AccessMode::ReadOnly));
        self.run(options, |tx, log_id| load_state(tx, log_id, None))
    }

    fn commit_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        next: &State,
    ) -> Result<()> {
        self.write(|tx, log_id| commit_cll_in(tx, log_id, expected_size, expected_checkpoint, next))
    }

    /// Reads the metadata row and the rows for the keys in `update` only, so
    /// its cost does not grow with the log's history.
    fn append_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        update: &StateAppend,
    ) -> Result<()> {
        self.write(|tx, log_id| {
            let metadata = lock_metadata(tx, log_id)?;
            let current = sql::header_from_metadata(&metadata)?;
            let last = first::<Option<u64>>(
                tx,
                "SELECT MAX(position) FROM cll_nodes WHERE log_id=?",
                (log_id,),
            )?
            .flatten();
            engine::check_header(&current, last)?;
            let next = engine::apply_append(&current, expected_size, expected_checkpoint, update)?;
            let mut added = Vec::new();
            for row in &update.witnesses {
                let stored = find_witness(tx, log_id, &row.witness_id, row.checkpoint_size)?;
                if engine::merge_witness(stored.as_ref(), row)? {
                    added.push(engine::stamp_witness(row));
                }
            }
            tx.exec_drop(
                "UPDATE cll_meta SET state=? WHERE log_id=?",
                (sql::metadata_json(&next)?, log_id),
            )
            .map_err(classify)?;
            for (offset, node) in update.nodes.iter().enumerate() {
                tx.exec_drop(
                    "INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)",
                    (log_id, current.size + offset as u64, node),
                )
                .map_err(classify)?;
            }
            for row in &added {
                tx.exec_drop(
                    "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)",
                    (
                        log_id,
                        &row.witness_id,
                        row.checkpoint_size.to_string(),
                        row.attempts,
                        sql::witness_json(row)?,
                    ),
                )
                .map_err(classify)?;
            }
            Ok(())
        })
    }
}

impl WitnessStateStore for MysqlStore {
    fn pending_witnesses(&self, now: Timestamp, limit: usize) -> Result<Vec<WitnessState>> {
        self.read(|conn, log_id| {
            engine::validate_pending_query(now, limit)?;
            let rows = sql::witnesses_from_rows(&witness_rows(conn, log_id)?)?;
            engine::pending_witnesses(&rows, now, limit)
        })
    }

    fn pending_witnesses_for(
        &self,
        witness_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<WitnessState>> {
        self.read(|conn, log_id| {
            engine::validate_pending_query_for(witness_id, now, limit)?;
            let rows = sql::witnesses_from_rows(&witness_rows_for(conn, log_id, witness_id)?)?;
            engine::pending_witnesses_for(&rows, witness_id, now, limit)
        })
    }

    fn get_witness(&self, witness_id: &str, checkpoint_size: u64) -> Result<Option<WitnessState>> {
        self.read(|conn, log_id| {
            engine::validate_witness_key(witness_id, checkpoint_size)?;
            find_witness(conn, log_id, witness_id, checkpoint_size)
        })
    }

    fn commit_witness(&self, expected_attempts: u32, next: &WitnessState) -> Result<()> {
        let next = &engine::stamp_witness(next);
        self.write(|tx, log_id| {
            engine::validate_witness(next, ErrorCode::Invalid)?;
            let stored = find_witness(tx, log_id, &next.witness_id, next.checkpoint_size)?;
            let updated = engine::apply_witness(stored.as_ref(), expected_attempts, next)?;
            tx.exec_drop(
                "UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?",
                (
                    updated.attempts,
                    sql::witness_json(&updated)?,
                    log_id,
                    &updated.witness_id,
                    updated.checkpoint_size.to_string(),
                    expected_attempts,
                ),
            )
            .map_err(classify)?;
            if tx.affected_rows() != 1 {
                return Err(Error::contention("witness compare-and-set failed"));
            }
            Ok(())
        })
    }
}

/// A [`LogTransaction`] on a [`MysqlStore`]: `READ COMMITTED`, holding the
/// log's `cll_meta` row lock. It holds the handle until it ends, and stays on
/// the thread that began it.
pub struct MysqlTransaction<'a> {
    store: &'a MysqlStore,
    /// `None` once the transaction has ended. The driver's transaction comes
    /// first, so it is rolled back before the handle is released.
    open: Option<(
        ::mysql::Transaction<'static>,
        RwLockWriteGuard<'a, Option<Pool>>,
    )>,
    failed: bool,
}

impl std::fmt::Debug for MysqlTransaction<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MysqlTransaction")
            .field("log_id", &self.store.log_id)
            .field("ended", &self.open.is_none())
            .field("failed", &self.failed)
            .finish()
    }
}

impl Transactional for MysqlStore {
    type Transaction<'a> = MysqlTransaction<'a>;

    fn transaction(&self) -> Result<MysqlTransaction<'_>> {
        self.owner.check_free()?;
        let guard = self.pool.write().unwrap_or_else(|e| e.into_inner());
        let options = TxOpts::default().set_isolation_level(Some(IsolationLevel::ReadCommitted));
        let tx = guard
            .as_ref()
            .ok_or_else(Error::closed)?
            .start_transaction(options)
            .map_err(classify)?;
        self.owner.claim();
        let mut transaction = MysqlTransaction {
            store: self,
            open: Some((tx, guard)),
            failed: false,
        };
        // Dropping the transaction on failure rolls it back.
        transaction.operation(|tx, log_id| lock_metadata(tx, log_id).map(drop))?;
        Ok(transaction)
    }
}

/// Whether the session is still in its transaction. The driver exposes no
/// server status, so this asks for something the server refuses inside one
/// (ER_CANT_CHANGE_TX_CHARACTERISTICS) and that changes neither the
/// transaction nor its savepoints.
fn in_transaction(conn: &mut impl Queryable) -> Result<bool> {
    match conn.query_drop("SET TRANSACTION ISOLATION LEVEL READ COMMITTED") {
        Ok(()) => Ok(false),
        Err(::mysql::Error::MySqlError(e)) if e.code == 1568 => Ok(true),
        Err(error) => Err(classify(error)),
    }
}

impl MysqlTransaction<'_> {
    /// The driver's transaction, for the application's own writes to the same
    /// database; `invalid` once the transaction has ended.
    ///
    /// The backend does not watch these statements. Run only statements a
    /// rollback undoes (never `COMMIT`, `ROLLBACK` or one that commits
    /// implicitly, such as DDL), do not change the isolation level or
    /// autocommit, and let a failed statement roll the transaction back
    /// instead of continuing.
    pub fn connection(&mut self) -> Result<&mut ::mysql::Transaction<'static>> {
        self.open.as_mut().map(|(tx, _)| tx).ok_or_else(txn::ended)
    }

    fn operation<T>(
        &mut self,
        operation: impl FnOnce(&mut ::mysql::Transaction<'static>, &str) -> Result<T>,
    ) -> Result<T> {
        let failed = self.failed;
        let log_id = &self.store.log_id;
        let (tx, _guard) = self.open.as_mut().ok_or_else(txn::ended)?;
        let result = txn::check(failed, || in_transaction(tx)).and_then(|()| operation(tx, log_id));
        self.failed |= result.is_err();
        result
    }
}

impl LogTransaction for MysqlTransaction<'_> {
    fn append(&mut self, input: &AppendInput) -> Result<AppendResult> {
        self.operation(|tx, log_id| append_in(tx, log_id, input))
    }

    fn commit_cll(
        &mut self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        next: &State,
    ) -> Result<()> {
        self.operation(|tx, log_id| {
            commit_cll_in(tx, log_id, expected_size, expected_checkpoint, next)
        })
    }

    fn commit(&mut self) -> Result<()> {
        let ready = self.operation(|_, _| Ok(()));
        let (tx, _guard) = self.open.take().ok_or_else(txn::ended)?;
        self.store.owner.release();
        if let Err(error) = ready {
            // Rolls back while `_guard` still holds the handle.
            drop(tx);
            return Err(error);
        }
        tx.commit().map_err(classify)
    }

    fn rollback(&mut self) -> Result<()> {
        let (tx, _guard) = self.open.take().ok_or_else(txn::ended)?;
        self.store.owner.release();
        tx.rollback().map_err(classify)
    }
}

impl Drop for MysqlTransaction<'_> {
    fn drop(&mut self) {
        if self.open.is_some() {
            let _ = self.rollback();
        }
    }
}

impl Backend for MysqlStore {
    /// Waits for operations on this handle, then closes its connections.
    /// Repeating it succeeds.
    fn close(&self) -> Result<()> {
        self.owner.check_free()?;
        drop(self.pool.write().unwrap_or_else(|e| e.into_inner()).take());
        Ok(())
    }
}

/// What only the private helpers can reach; the rest is in
/// tests/log_backends.rs.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_check_failures() {
        let url = match std::env::var("CLL_MYSQL_URL") {
            Ok(url) if !url.is_empty() => url,
            _ if std::env::var_os("CI").is_some() => panic!("CI requires CLL_MYSQL_URL"),
            _ => {
                eprintln!("skipping: CLL_MYSQL_URL is unset");
                return;
            }
        };
        let server = Pool::new(url.as_str()).unwrap();
        let mut admin = server.get_conn().unwrap();
        let name = format!("rs_engine_{}", std::process::id());
        admin
            .query_drop(format!("CREATE DATABASE `{name}`"))
            .unwrap();
        // One connection creates, kills and drops, so a one-connection pool
        // cannot block the cleanup.
        let mut admin = DropDatabase(admin, name.clone());
        let (base, _) = url.rsplit_once('/').unwrap();
        let pool = Pool::new(format!("{base}/{name}").as_str()).unwrap();
        let mut conn = pool.get_conn().unwrap();

        // DDL that yields another engine is caught before the metadata insert.
        let nodes = SCHEMA[2].replace("InnoDB", "MyISAM");
        let schema = [SCHEMA[0], SCHEMA[1], nodes.as_str(), SCHEMA[3]];
        let error = provision(&mut conn, "default", &schema).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt);
        let rows: Option<u64> = conn.query_first("SELECT COUNT(*) FROM cll_meta").unwrap();

        // A failed metadata query is a driver error, not corruption.
        admin
            .0
            .query_drop(format!("KILL {}", conn.connection_id()))
            .unwrap();
        let error = check_schema(&mut conn, true).unwrap_err();
        assert_eq!(rows, Some(0));
        assert_eq!(error.code(), ErrorCode::Storage);
    }

    struct DropDatabase(::mysql::PooledConn, String);

    impl Drop for DropDatabase {
        fn drop(&mut self) {
            let _ = self.0.query_drop(format!("DROP DATABASE `{}`", self.1));
        }
    }
}

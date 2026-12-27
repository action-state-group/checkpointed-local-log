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
//! A `sha256` log lives in the `cll_*` tables; a `sha384` log (MMR_SHA384,
//! the CNSA 2.0 profile's log) in the `cll384_*` tables, the same DDL renamed
//! with `BINARY(48)` values, created by [`MysqlStore::init_with_hash`].
//! [`MysqlStore::open`] reads the log's hash from the tables that hold it.
//!
//! The target is a `mysql://user:password@host:port/database` URL.

/// The driver whose transaction [`MysqlTransaction::connection`] returns. Its
/// major version is part of this crate's public API.
pub use ::mysql;

use super::engine;
use super::sql::{self, Log, WitnessRow};
use super::txn::{self, Owner};
use super::{
    validate_identifier, AppendInput, AppendOutcome, AppendResult, Backend, CheckpointStateStore,
    Entry, EntryCounter, EntrySource, EntryStore, Error, ErrorCode, LogHash, LogTransaction,
    Result, State, StateAppend, Timestamp, Transactional, WitnessState, WitnessStateStore,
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
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin PRIMARY KEY,
  state LONGBLOB NOT NULL
) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  seq BIGINT UNSIGNED NOT NULL,
  value BINARY(32) NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE KEY uq_cll_entry(log_id, value)
) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  position BIGINT UNSIGNED NOT NULL,
  node BINARY(32) NOT NULL,
  PRIMARY KEY(log_id, position)
) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  witness_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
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
    hash: LogHash,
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
    ///
    /// A new log is a `sha256` log. It never creates a log under an ID the
    /// other hash already uses (`unsupported`).
    pub fn init(url: &str, log_id: &str) -> Result<()> {
        Self::init_with_hash(url, log_id, LogHash::Sha256)
    }

    /// [`MysqlStore::init`] for a log of the hash `hash`: a `sha384` log gets
    /// its own `cll384_*` tables.
    pub fn init_with_hash(url: &str, log_id: &str, hash: LogHash) -> Result<()> {
        let pool = connect(url, log_id)?;
        let mut conn = pool.get_conn().map_err(classify)?;
        let hash = resolve(&mut conn, log_id, Some(hash), true)?;
        let schema: Vec<String> = SCHEMA.iter().map(|s| sql::sql_for(hash, s)).collect();
        provision(&mut conn, Log { id: log_id, hash }, &schema)?;
        drop(conn);
        Self::checked(pool, log_id, hash, true)?.close()
    }

    /// Opens and validates an existing log without DDL or data writes.
    /// Reads need only SELECT; writes need the matching grants. The log's
    /// hash is read from the database: `sha256` logs live in the `cll_*`
    /// tables and `sha384` logs in the `cll384_*` tables. An ID in both is
    /// `unsupported`: open one with [`MysqlStore::open_with_hash`].
    pub fn open(url: &str, log_id: &str) -> Result<Self> {
        Self::opened(url, log_id, None, true)
    }

    /// [`MysqlStore::open`] for the log of the hash `hash` only. A log of the
    /// other hash alone under the same ID is `unsupported`, naming the hash
    /// found.
    pub fn open_with_hash(url: &str, log_id: &str, hash: LogHash) -> Result<Self> {
        Self::opened(url, log_id, Some(hash), true)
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

    fn opened(url: &str, log_id: &str, want: Option<LogHash>, validate: bool) -> Result<Self> {
        let pool = connect(url, log_id)?;
        let mut conn = pool.get_conn().map_err(classify)?;
        let hash = resolve(&mut conn, log_id, want, false)?;
        drop(conn);
        Self::checked(pool, log_id, hash, validate)
    }

    /// Opens an existing log, for reading and appending, without validating
    /// its complete state: it checks only the tables, their engine and the
    /// log's metadata row. Every operation still rejects as `corrupt` a malformed row it
    /// reads, but a gap or a bad old row it does not read goes unreported. The
    /// CLL state is still checked whenever `load_cll` or `commit_cll` reads it.
    pub fn open_unvalidated(url: &str, log_id: &str) -> Result<Self> {
        Self::opened(url, log_id, None, false)
    }

    fn checked(pool: Pool, log_id: &str, hash: LogHash, validate: bool) -> Result<Self> {
        let store = Self {
            pool: RwLock::new(Some(pool)),
            owner: Owner::default(),
            log_id: log_id.to_owned(),
            hash,
        };
        store.read(|conn, log| check_schema(conn, log.hash, true))?;
        store.read(check_spelling)?;
        if validate {
            store.read(validate_entries)?;
            store.load_cll()?;
        } else {
            store.read(|conn, log| metadata(conn, log).map(drop))?;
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
        operation: impl FnOnce(&mut ::mysql::PooledConn, Log<'_>) -> Result<T>,
    ) -> Result<T> {
        let guard = self.pool()?;
        let pool = guard.as_ref().ok_or_else(Error::closed)?;
        let mut conn = pool.get_conn().map_err(classify)?;
        operation(&mut conn, self.log())
    }

    /// Runs `operation` in a transaction, committing on success. Dropping an
    /// uncommitted transaction rolls it back.
    fn run<T>(
        &self,
        options: TxOpts,
        operation: impl FnOnce(&mut ::mysql::Transaction<'static>, Log<'_>) -> Result<T>,
    ) -> Result<T> {
        let guard = self.pool()?;
        let pool = guard.as_ref().ok_or_else(Error::closed)?;
        let mut tx = pool.start_transaction(options).map_err(classify)?;
        let value = operation(&mut tx, self.log())?;
        tx.commit().map_err(classify)?;
        Ok(value)
    }

    fn write<T>(
        &self,
        operation: impl FnOnce(&mut ::mysql::Transaction<'static>, Log<'_>) -> Result<T>,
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
fn check_schema(conn: &mut impl Queryable, hash: LogHash, require_all: bool) -> Result<()> {
    let tables = ["cll_meta", "cll_entries", "cll_nodes", "cll_witnesses"]
        .map(|table| sql::sql_for(hash, table));
    let rows: Vec<(String, Option<String>)> = all(
        conn,
        "SELECT table_name,engine FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN (?,?,?,?)",
        (&tables[0], &tables[1], &tables[2], &tables[3]),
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
    match tables
        .iter()
        .find(|table| !found.iter().any(|name| name == *table))
    {
        Some(table) if require_all => {
            Err(Error::corrupt(format!("missing table {table}; call init")))
        }
        _ => Ok(()),
    }
}

/// The hash whose tables hold the log ([`sql::resolve_log`]).
fn resolve(
    conn: &mut impl Queryable,
    log_id: &str,
    want: Option<LogHash>,
    initialize: bool,
) -> Result<LogHash> {
    let mut holds = |hash: LogHash| -> Result<bool> {
        let log = Log { id: log_id, hash };
        let tables: Option<u64> = first(
            conn,
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?",
            (log.sql("cll_meta"),),
        )?;
        if tables.unwrap_or(0) == 0 {
            return Ok(false);
        }
        let rows: Option<u64> = first(
            conn,
            log.sql("SELECT COUNT(*) FROM cll_meta WHERE log_id=?")
                .as_str(),
            (log_id,),
        )?;
        Ok(rows.unwrap_or(0) > 0)
    };
    let sha256 = holds(LogHash::Sha256)?;
    let sha384 = holds(LogHash::Sha384)?;
    sql::resolve_log(log_id, sha256, sha384, want, initialize)
}

/// Refuses a log ID whose stored row differs from it: tables made before their
/// ID columns took `utf8mb4_bin` compare IDs without case, so `DEMO` would
/// read and write the log `demo`.
fn check_spelling(conn: &mut impl Queryable, log: Log<'_>) -> Result<()> {
    let stored: Option<String> = first(
        conn,
        log.sql("SELECT log_id FROM cll_meta WHERE log_id=?")
            .as_str(),
        (log.id,),
    )?;
    // One read answers both questions: a row found later could be another
    // spelling, created since.
    match stored {
        Some(stored) if stored != log.id => Err(Error::invalid(format!(
            "log ID {:?} matches the stored log {stored:?} only without case",
            log.id
        ))),
        Some(_) => Ok(()),
        None => Err(Error::corrupt("missing CLL metadata; call init")),
    }
}

/// Creates the missing tables and the log's metadata row. A table of another
/// engine is refused before any is created.
fn provision(conn: &mut impl Queryable, log: Log<'_>, schema: &[String]) -> Result<()> {
    check_schema(conn, log.hash, false)?;
    for statement in schema {
        conn.query_drop(statement).map_err(classify)?;
    }
    check_schema(conn, log.hash, true)?;
    conn.exec_drop(
        log.sql("INSERT IGNORE INTO cll_meta(log_id,state) VALUES(?,?)")
            .as_str(),
        (log.id, sql::metadata_json(&State::default())?),
    )
    .map_err(classify)
}

fn lock_metadata(tx: &mut impl Queryable, log: Log<'_>) -> Result<Vec<u8>> {
    first::<Vec<u8>>(
        tx,
        log.sql("SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE")
            .as_str(),
        (log.id,),
    )?
    .ok_or_else(|| Error::corrupt("missing CLL metadata; call init"))
}

fn validate_entries(conn: &mut impl Queryable, log: Log<'_>) -> Result<()> {
    let rows: Vec<(u64, i64, String)> = all(
        conn,
        log.sql("SELECT seq,OCTET_LENGTH(value),appended_at FROM cll_entries WHERE log_id=? ORDER BY seq").as_str(),
        (log.id,),
    )?;
    for (expected, (seq, width, at)) in (1u64..).zip(rows) {
        sql::check_entry_row(expected, i128::from(seq), width, &at, log.hash)?;
    }
    Ok(())
}

fn witness_rows(conn: &mut impl Queryable, log: Log<'_>) -> Result<Vec<WitnessRow>> {
    let rows: Vec<(String, String, i64, Vec<u8>)> = all(
        conn,
        log.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id").as_str(),
        (log.id,),
    )?;
    Ok(witness_row_values(rows))
}

/// The rows of one witness, served by the primary key
/// `(log_id, witness_id, checkpoint_size)`.
fn witness_rows_for(
    conn: &mut impl Queryable,
    log: Log<'_>,
    witness_id: &str,
) -> Result<Vec<WitnessRow>> {
    let rows: Vec<(String, String, i64, Vec<u8>)> = all(
        conn,
        log.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? ORDER BY checkpoint_size,witness_id").as_str(),
        (log.id, witness_id),
    )?;
    // A column that compares without case also matches other spellings.
    let mut rows = witness_row_values(rows);
    rows.retain(|row| row.witness_id == witness_id);
    Ok(rows)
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

fn metadata(conn: &mut impl Queryable, log: Log<'_>) -> Result<Vec<u8>> {
    first::<Vec<u8>>(
        conn,
        log.sql("SELECT state FROM cll_meta WHERE log_id=?")
            .as_str(),
        (log.id,),
    )?
    .ok_or_else(|| Error::corrupt("missing CLL metadata; call init"))
}

fn load_state(conn: &mut impl Queryable, log: Log<'_>, locked: Option<Vec<u8>>) -> Result<State> {
    let metadata = match locked {
        Some(locked) => locked,
        None => metadata(conn, log)?,
    };
    let nodes: Vec<(u64, Vec<u8>)> = all(
        conn,
        log.sql("SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position")
            .as_str(),
        (log.id,),
    )?;
    sql::state_from_rows(log.hash, &metadata, nodes, &witness_rows(conn, log)?)
}

fn find_entry(conn: &mut impl Queryable, log: Log<'_>, value: &[u8]) -> Result<Option<Entry>> {
    first::<(u64, Vec<u8>, String)>(
        conn,
        log.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?")
            .as_str(),
        (log.id, value),
    )?
    .map(|(seq, value, at)| sql::entry_from_row(i128::from(seq), value, &at, log.hash))
    .transpose()
}

fn find_witness(
    conn: &mut impl Queryable,
    log: Log<'_>,
    witness_id: &str,
    checkpoint_size: u64,
) -> Result<Option<WitnessState>> {
    let size = checkpoint_size.to_string();
    first::<(String, i64, Vec<u8>)>(
        conn,
        log.sql("SELECT witness_id,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?").as_str(),
        (log.id, witness_id, &size),
    )?
    .filter(|(stored, _, _)| stored == witness_id)
    .map(|(_, attempts, json)| {
        sql::witness_from_row(&WitnessRow {
            witness_id: witness_id.to_owned(),
            checkpoint_size: size.clone(),
            attempts,
            json,
        }, log.hash)
    })
    .transpose()
}

fn append_in(tx: &mut impl Queryable, log: Log<'_>, input: &AppendInput) -> Result<AppendResult> {
    engine::validate_append(input, log.hash)?;
    lock_metadata(tx, log)?;
    if let Some(entry) = find_entry(tx, log, &input.value)? {
        return Ok(AppendResult {
            entry,
            outcome: AppendOutcome::Idempotent,
        });
    }
    // The next seq comes from the entry rows, never the MMR size.
    let last: Option<u64> = first::<Option<u64>>(
        tx,
        log.sql("SELECT MAX(seq) FROM cll_entries WHERE log_id=?")
            .as_str(),
        (log.id,),
    )?
    .flatten();
    let seq = sql::entry_count(last.map(i128::from))? + 1;
    if seq > super::MAX_PORTABLE_INTEGER {
        return Err(Error::invalid("entry sequence exceeds the portable range"));
    }
    tx.exec_drop(
        log.sql("INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)")
            .as_str(),
        (
            log.id,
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

/// The stored state of the log, whose node 0 is in `nodes`: a log in the newer
/// leaf format is stored so that earlier releases cannot load it.
fn state_metadata(
    conn: &mut impl Queryable,
    log: Log<'_>,
    state: &State,
    nodes: &[Vec<u8>],
) -> Result<Vec<u8>> {
    if log.hash == LogHash::Sha256 && !nodes.is_empty() {
        let first: Option<Vec<u8>> = conn
            .exec_first(
                log.sql("SELECT value FROM cll_entries WHERE log_id=? AND seq=1")
                    .as_str(),
                (log.id,),
            )
            .map_err(classify)?;
        if engine::in_newer_leaf_format(nodes, first.as_deref()) {
            return sql::guarded_metadata_json(state);
        }
    }
    sql::metadata_json(state)
}

fn commit_cll_in(
    tx: &mut impl Queryable,
    log: Log<'_>,
    expected_size: u64,
    expected_checkpoint: Option<&[u8]>,
    next: &State,
) -> Result<()> {
    let metadata = lock_metadata(tx, log)?;
    let current = load_state(tx, log, Some(metadata))?;
    let updated = engine::apply_cll(&current, expected_size, expected_checkpoint, next)?;
    let metadata = state_metadata(tx, log, &updated, &updated.nodes)?;
    tx.exec_drop(
        log.sql("UPDATE cll_meta SET state=? WHERE log_id=?")
            .as_str(),
        (metadata, log.id),
    )
    .map_err(classify)?;
    let (nodes, witnesses) = sql::added_rows(&current, &updated);
    for (offset, node) in nodes.iter().enumerate() {
        tx.exec_drop(
            log.sql("INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)")
                .as_str(),
            (log.id, (current.nodes.len() + offset) as u64, node),
        )
        .map_err(classify)?;
    }
    for row in witnesses {
        tx.exec_drop(
            log.sql("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)").as_str(),
            (
                log.id,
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
        self.read(|conn, log| {
            let last: Option<u64> = first::<Option<u64>>(
                conn,
                log.sql("SELECT MAX(seq) FROM cll_entries WHERE log_id=?")
                    .as_str(),
                (log.id,),
            )?
            .flatten();
            sql::entry_count(last.map(i128::from))
        })
    }
}

impl EntrySource for MysqlStore {
    fn scan_entries(&self, after_seq: u64, limit: usize) -> Result<Vec<Entry>> {
        self.read(|conn, log| {
            engine::validate_scan(after_seq, limit)?;
            let rows: Vec<(u64, Vec<u8>, String)> = all(
                conn,
                log.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?").as_str(),
                (log.id, after_seq, limit as u64),
            )?;
            rows.into_iter()
                .map(|(seq, value, at)| sql::entry_from_row(i128::from(seq), value, &at, log.hash))
                .collect()
        })
    }
}

impl EntryStore for MysqlStore {
    fn append(&self, input: &AppendInput) -> Result<AppendResult> {
        self.write(|tx, log| append_in(tx, log, input))
    }

    fn get_entry(&self, value: &[u8]) -> Result<Entry> {
        self.read(|conn, log| {
            engine::validate_entry_value(value, log.hash)?;
            find_entry(conn, log, value)?
                .ok_or_else(|| Error::not_found("no entry holds this value"))
        })
    }
}

impl CheckpointStateStore for MysqlStore {
    fn defaults_to_mmr01(&self) -> bool {
        true
    }

    /// Reads metadata, nodes and witness rows in one consistent read-only
    /// snapshot; never reads entries.
    fn load_cll(&self) -> Result<State> {
        let options = TxOpts::default()
            .set_isolation_level(Some(IsolationLevel::RepeatableRead))
            .set_access_mode(Some(AccessMode::ReadOnly));
        self.run(options, |tx, log| load_state(tx, log, None))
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
            let metadata = lock_metadata(tx, log)?;
            let current = sql::header_from_metadata(&metadata, log.hash)?;
            let last = first::<Option<u64>>(
                tx,
                log.sql("SELECT MAX(position) FROM cll_nodes WHERE log_id=?").as_str(),
                (log.id,),
            )?
            .flatten();
            engine::check_header(&current, last)?;
            let next = engine::apply_append(&current, expected_size, expected_checkpoint, update)?;
            let mut added = Vec::new();
            for row in &update.witnesses {
                let stored = find_witness(tx, log, &row.witness_id, row.checkpoint_size)?;
                if engine::merge_witness(stored.as_ref(), row)? {
                    added.push(engine::stamp_witness(row));
                }
            }
            let node0: Option<Vec<u8>> = tx
                .exec_first(
                    log.sql("SELECT node FROM cll_nodes WHERE log_id=? AND position=0")
                        .as_str(),
                    (log.id,),
                )
                .map_err(classify)?;
            let node0 = node0.or_else(|| update.nodes.first().cloned());
            let metadata = state_metadata(tx, log, &next, node0.as_slice())?;
            tx.exec_drop(
                log.sql("UPDATE cll_meta SET state=? WHERE log_id=?").as_str(),
                (metadata, log.id),
            )
            .map_err(classify)?;
            for (offset, node) in update.nodes.iter().enumerate() {
                tx.exec_drop(
                    log.sql("INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)").as_str(),
                    (log.id, current.size + offset as u64, node),
                )
                .map_err(classify)?;
            }
            for row in &added {
                tx.exec_drop(
                    log.sql("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)").as_str(),
                    (
                        log.id,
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
        self.read(|conn, log| {
            engine::validate_pending_query(now, limit)?;
            let rows = sql::witnesses_from_rows(&witness_rows(conn, log)?, log.hash)?;
            engine::pending_witnesses(&rows, now, limit)
        })
    }

    fn pending_witnesses_for(
        &self,
        witness_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<WitnessState>> {
        self.read(|conn, log| {
            engine::validate_pending_query_for(witness_id, now, limit)?;
            let rows =
                sql::witnesses_from_rows(&witness_rows_for(conn, log, witness_id)?, log.hash)?;
            engine::pending_witnesses_for(&rows, witness_id, now, limit)
        })
    }

    fn get_witness(&self, witness_id: &str, checkpoint_size: u64) -> Result<Option<WitnessState>> {
        self.read(|conn, log| {
            engine::validate_witness_key(witness_id, checkpoint_size)?;
            find_witness(conn, log, witness_id, checkpoint_size)
        })
    }

    fn commit_witness(&self, expected_attempts: u32, next: &WitnessState) -> Result<()> {
        let next = &engine::stamp_witness(next);
        self.write(|tx, log| {
            engine::validate_witness(next, log.hash, ErrorCode::Invalid)?;
            let stored = find_witness(tx, log, &next.witness_id, next.checkpoint_size)?;
            let updated = engine::apply_witness(stored.as_ref(), expected_attempts, next, log.hash)?;
            tx.exec_drop(
                log.sql("UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?").as_str(),
                (
                    updated.attempts,
                    sql::witness_json(&updated)?,
                    log.id,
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
        transaction.operation(|tx, log| lock_metadata(tx, log).map(drop))?;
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
        operation: impl FnOnce(&mut ::mysql::Transaction<'static>, Log<'_>) -> Result<T>,
    ) -> Result<T> {
        let failed = self.failed;
        let log = self.store.log();
        let (tx, _guard) = self.open.as_mut().ok_or_else(txn::ended)?;
        let result = txn::check(failed, || in_transaction(tx)).and_then(|()| operation(tx, log));
        self.failed |= result.is_err();
        result
    }
}

impl LogTransaction for MysqlTransaction<'_> {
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
        let error = provision(
            &mut conn,
            Log {
                id: "default",
                hash: LogHash::Sha256,
            },
            &schema.map(String::from),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt);
        let rows: Option<u64> = conn.query_first("SELECT COUNT(*) FROM cll_meta").unwrap();

        // A failed metadata query is a driver error, not corruption.
        admin
            .0
            .query_drop(format!("KILL {}", conn.connection_id()))
            .unwrap();
        let error = check_schema(&mut conn, LogHash::Sha256, true).unwrap_err();
        assert_eq!(rows, Some(0));
        assert_eq!(error.code(), ErrorCode::Storage);
    }

    #[test]
    fn ids_are_compared_with_case() {
        let url = match std::env::var("CLL_MYSQL_URL") {
            Ok(url) if !url.is_empty() => url,
            _ if std::env::var_os("CI").is_some() => panic!("CI requires CLL_MYSQL_URL"),
            _ => {
                eprintln!("skipping: CLL_MYSQL_URL is unset");
                return;
            }
        };
        let server = Pool::new(url.as_str()).unwrap();
        let name = format!("rs_case_{}", std::process::id());
        let mut admin = server.get_conn().unwrap();
        admin
            .query_drop(format!("CREATE DATABASE `{name}`"))
            .unwrap();
        let mut admin = DropDatabase(admin, name.clone());
        admin.0.query_drop(format!("USE `{name}`")).unwrap();
        let (base, _) = url.rsplit_once('/').unwrap();
        let scratch = format!("{base}/{name}");

        // An earlier release's tables.
        for statement in SCHEMA {
            let old = statement.replace(" CHARACTER SET utf8mb4 COLLATE utf8mb4_bin", "");
            admin.0.query_drop(old).unwrap();
        }
        MysqlStore::init(&scratch, "demo").unwrap();
        for error in [
            MysqlStore::init(&scratch, "DEMO").err(),
            MysqlStore::open(&scratch, "DEMO").err(),
            MysqlStore::open_unvalidated(&scratch, "DEMO").err(),
        ] {
            assert_eq!(error.unwrap().code(), ErrorCode::Invalid);
        }
        admin
            .0
            .query_drop("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('demo','primary','1',0,'{}')")
            .unwrap();
        let store = MysqlStore::open_unvalidated(&scratch, "demo").unwrap();
        assert!(store.get_witness("PRIMARY", 1).unwrap().is_none());
        let next = WitnessState {
            witness_id: "PRIMARY".into(),
            checkpoint_size: 1,
            checkpoint: vec![1],
            attempts: 1,
            next_attempt_at: crate::log::Timestamp::now(),
            receipt: None,
            permanent: false,
            last_error: None,
            marks: Default::default(),
        };
        let error = store.commit_witness(0, &next).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Contention);
    }

    struct DropDatabase(::mysql::PooledConn, String);

    impl Drop for DropDatabase {
        fn drop(&mut self) {
            let _ = self.0.query_drop(format!("DROP DATABASE `{}`", self.1));
        }
    }
}

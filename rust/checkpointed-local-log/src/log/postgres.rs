// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend (Cargo feature `postgres`): the shared relational
//! schema of docs/backend-contract.md, the same DDL Go, TypeScript and Python
//! use, so any of them opens a log another wrote.
//!
//! [`PostgresStore::init`] creates the tables and the log's metadata row in
//! one transaction and is idempotent. [`PostgresStore::open`] requires both
//! and never creates them. Every write runs at `READ COMMITTED` and locks the
//! log's `cll_meta` row with `SELECT ... FOR UPDATE` before it reads, waiting
//! at most 50 seconds unless the session sets its own `lock_timeout`. A lock
//! timeout, deadlock, serialization failure or duplicate key of the log's own
//! tables is `contention`.
//!
//! A `sha256` log lives in the `cll_*` tables; a `sha384` log (MMR_SHA384,
//! the CNSA 2.0 profile's log) in the `cll384_*` tables, the same DDL
//! renamed, created by [`PostgresStore::init_with_hash`].
//! [`PostgresStore::open`] reads the log's hash from the tables that hold it.
//!
//! [`PostgresStore`] is [`Transactional`]: [`PostgresTransaction`] commits the
//! application's rows together with the log.
//!
//! The target is a `postgresql://user:password@host:port/database` URL or a
//! libpq keyword string. Connections are not encrypted: `sslmode=require` is
//! refused, and the default `prefer` connects in plain text.

/// The driver whose client [`PostgresTransaction::connection`] returns. Its
/// minor version is part of this crate's public API.
pub use ::postgres;

use super::engine;
use super::sql::{self, Log, WitnessRow};
use super::txn::{self, Owner};
use super::{
    validate_identifier, AppendInput, AppendOutcome, AppendResult, Backend, CheckpointStateStore,
    Entry, EntryCounter, EntrySource, EntryStore, Error, ErrorCode, LogHash, LogTransaction,
    Result, State, StateAppend, Timestamp, Transactional, WitnessState, WitnessStateStore,
};
use ::postgres::error::SqlState;
use ::postgres::types::FromSqlOwned;
use ::postgres::{Client, Config, GenericClient, IsolationLevel, NoTls, Row};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The shared PostgreSQL DDL (docs/backend-contract.md, "Relational schema"),
/// one statement per element.
pub const SCHEMA: [&str; 4] = [
    "CREATE TABLE IF NOT EXISTS cll_meta (
  log_id VARCHAR(191) PRIMARY KEY,
  state BYTEA NOT NULL
)",
    "CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) NOT NULL,
  seq BIGINT NOT NULL,
  value BYTEA NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE(log_id, value)
)",
    "CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) NOT NULL,
  position BIGINT NOT NULL,
  node BYTEA NOT NULL,
  PRIMARY KEY(log_id, position)
)",
    "CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) NOT NULL,
  witness_id VARCHAR(191) NOT NULL,
  checkpoint_size VARCHAR(32) NOT NULL,
  attempts BIGINT NOT NULL,
  witness BYTEA NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
)",
];

/// The advisory lock every language's `init` holds while it reads and creates
/// the tables.
const SCHEMA_LOCK: i64 = 1_668_050_015;
/// Bounds one transaction's lock waits, unless the session already does.
const LOCK_TIMEOUT: &str =
    "SELECT set_config('lock_timeout','50s',true) WHERE current_setting('lock_timeout')='0'";

/// A connection, replaced before an operation when it no longer answers.
struct Session {
    client: Client,
    /// Set when a rollback could not be confirmed.
    broken: bool,
}

/// A [`Backend`] over one log in a PostgreSQL database. The handle owns one
/// connection, serializes its operations on it and can be shared across
/// threads.
pub struct PostgresStore {
    /// `None` once closed.
    session: Mutex<Option<Session>>,
    config: Config,
    owner: Owner,
    log_id: String,
    hash: LogHash,
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The connection configuration holds the password.
        f.debug_struct("PostgresStore")
            .field("log_id", &self.log_id)
            .finish_non_exhaustive()
    }
}

fn classify(error: ::postgres::Error) -> Error {
    let own_table = error
        .as_db_error()
        .and_then(|e| e.table())
        .is_some_and(|table| table.starts_with("cll_") || table.starts_with("cll384_"));
    let code = match error.code() {
        Some(state)
            if *state == SqlState::T_R_SERIALIZATION_FAILURE
                || *state == SqlState::T_R_DEADLOCK_DETECTED
                || *state == SqlState::LOCK_NOT_AVAILABLE =>
        {
            ErrorCode::Contention
        }
        // Only the log's own keys: an application's deferred constraint can
        // fail at COMMIT.
        Some(state) if *state == SqlState::UNIQUE_VIOLATION && own_table => ErrorCode::Contention,
        // The cll_* tables are missing or have an incompatible shape.
        Some(state)
            if *state == SqlState::UNDEFINED_TABLE || *state == SqlState::UNDEFINED_COLUMN =>
        {
            ErrorCode::Corrupt
        }
        _ => ErrorCode::Storage,
    };
    Error::with_source(code, "PostgreSQL", error)
}

fn parse(url: &str, log_id: &str) -> Result<Config> {
    validate_identifier(log_id)?;
    // The driver's parse error is dropped: it may quote the password.
    url.parse()
        .map_err(|_| Error::invalid("invalid PostgreSQL connection string"))
}

fn connect(config: &Config) -> Result<Session> {
    Ok(Session {
        client: config.connect(NoTls).map_err(classify)?,
        broken: false,
    })
}

/// A column of a stored row; a value of the wrong type is durable data of the
/// wrong shape.
fn column<T: FromSqlOwned>(row: &Row, index: usize) -> Result<T> {
    row.try_get(index)
        .map_err(|e| Error::with_source(ErrorCode::Corrupt, "stored row", e))
}

/// How many of the log hash's tables (`cll_*` or `cll384_*`) the search path
/// resolves. A view has no row to lock and PostgreSQL empties an unlogged
/// table after a crash, so either is `corrupt`, as are tables in different
/// schemas, where two search paths would lock different rows.
fn check_schema(client: &mut impl GenericClient, hash: LogHash) -> Result<usize> {
    let rows = client
        .query(
            &sql::sql_for(
                hash,
                "SELECT t.name,c.relkind::text,c.relpersistence::text,c.relnamespace::bigint \
             FROM (VALUES ('cll_meta'),('cll_entries'),('cll_nodes'),('cll_witnesses')) AS t(name) \
             JOIN pg_catalog.pg_class c ON c.oid=to_regclass(t.name)",
            ),
            &[],
        )
        .map_err(classify)?;
    let mut schema = None;
    for row in &rows {
        let (name, kind, persistence): (String, String, String) =
            (column(row, 0)?, column(row, 1)?, column(row, 2)?);
        let namespace: i64 = column(row, 3)?;
        if *schema.get_or_insert(namespace) != namespace {
            return Err(Error::corrupt("the CLL tables are in different schemas"));
        }
        if kind != "r" || persistence != "p" {
            return Err(Error::corrupt(format!(
                "{name} is not an ordinary logged table"
            )));
        }
    }
    Ok(rows.len())
}

/// The hash whose tables hold the log ([`sql::resolve_log`]).
fn resolve(
    client: &mut impl GenericClient,
    log_id: &str,
    want: Option<LogHash>,
    initialize: bool,
) -> Result<LogHash> {
    let mut holds = |hash: LogHash| -> Result<bool> {
        let log = Log { id: log_id, hash };
        let present = client
            .query_one(
                "SELECT to_regclass($1) IS NOT NULL",
                &[&log.sql("cll_meta")],
            )
            .map_err(classify)?;
        if !column::<bool>(&present, 0)? {
            return Ok(false);
        }
        let rows = client
            .query_one(
                log.sql("SELECT COUNT(*) FROM cll_meta WHERE log_id=$1")
                    .as_str(),
                &[&log_id],
            )
            .map_err(classify)?;
        Ok(column::<i64>(&rows, 0)? > 0)
    };
    let sha256 = holds(LogHash::Sha256)?;
    let sha384 = holds(LogHash::Sha384)?;
    sql::resolve_log(log_id, sha256, sha384, want, initialize)
}

/// Bounds the transaction's lock waits and locks the log's row, returning its
/// metadata.
fn lock_log(client: &mut impl GenericClient, log: Log<'_>) -> Result<Vec<u8>> {
    client.execute(LOCK_TIMEOUT, &[]).map_err(classify)?;
    let row = client
        .query_opt(
            log.sql("SELECT state FROM cll_meta WHERE log_id=$1 FOR UPDATE")
                .as_str(),
            &[&log.id],
        )
        .map_err(classify)?
        .ok_or_else(|| Error::corrupt("missing CLL metadata; call init"))?;
    column(&row, 0)
}

fn metadata(client: &mut impl GenericClient, log: Log<'_>) -> Result<Vec<u8>> {
    let row = client
        .query_opt(
            log.sql("SELECT state FROM cll_meta WHERE log_id=$1")
                .as_str(),
            &[&log.id],
        )
        .map_err(classify)?
        .ok_or_else(|| Error::corrupt("missing CLL metadata; call init"))?;
    column(&row, 0)
}

fn validate_entries(client: &mut impl GenericClient, log: Log<'_>) -> Result<()> {
    let rows = client
        .query(
            log.sql("SELECT seq,octet_length(value),appended_at FROM cll_entries WHERE log_id=$1 ORDER BY seq").as_str(),
            &[&log.id],
        )
        .map_err(classify)?;
    for (expected, row) in (1u64..).zip(&rows) {
        let seq: i64 = column(row, 0)?;
        let width: i32 = column(row, 1)?;
        let at: String = column(row, 2)?;
        sql::check_entry_row(expected, i128::from(seq), i64::from(width), &at, log.hash)?;
    }
    Ok(())
}

fn witness_values(rows: &[Row]) -> Result<Vec<WitnessRow>> {
    rows.iter()
        .map(|row| {
            Ok(WitnessRow {
                witness_id: column(row, 0)?,
                checkpoint_size: column(row, 1)?,
                attempts: column(row, 2)?,
                json: column(row, 3)?,
            })
        })
        .collect()
}

fn witness_rows(client: &mut impl GenericClient, log: Log<'_>) -> Result<Vec<WitnessRow>> {
    let rows = client
        .query(
            log.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=$1 ORDER BY checkpoint_size,witness_id").as_str(),
            &[&log.id],
        )
        .map_err(classify)?;
    witness_values(&rows)
}

/// The rows of one witness, served by the primary key
/// `(log_id, witness_id, checkpoint_size)`.
fn witness_rows_for(
    client: &mut impl GenericClient,
    log: Log<'_>,
    witness_id: &str,
) -> Result<Vec<WitnessRow>> {
    let rows = client
        .query(
            log.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=$1 AND witness_id=$2 ORDER BY checkpoint_size,witness_id").as_str(),
            &[&log.id, &witness_id],
        )
        .map_err(classify)?;
    witness_values(&rows)
}

fn load_state(
    client: &mut impl GenericClient,
    log: Log<'_>,
    locked: Option<Vec<u8>>,
) -> Result<State> {
    let metadata = match locked {
        Some(locked) => locked,
        None => metadata(client, log)?,
    };
    let nodes = client
        .query(
            log.sql("SELECT position,node FROM cll_nodes WHERE log_id=$1 ORDER BY position")
                .as_str(),
            &[&log.id],
        )
        .map_err(classify)?
        .iter()
        .map(|row| {
            let position: i64 = column(row, 0)?;
            let position = u64::try_from(position)
                .map_err(|_| Error::corrupt("stored node position is negative"))?;
            Ok((position, column(row, 1)?))
        })
        .collect::<Result<Vec<(u64, Vec<u8>)>>>()?;
    sql::state_from_rows(log.hash, &metadata, nodes, &witness_rows(client, log)?)
}

fn entry(row: &Row, hash: LogHash) -> Result<Entry> {
    let seq: i64 = column(row, 0)?;
    let at: String = column(row, 2)?;
    sql::entry_from_row(i128::from(seq), column(row, 1)?, &at, hash)
}

fn find_entry(
    client: &mut impl GenericClient,
    log: Log<'_>,
    value: &[u8],
) -> Result<Option<Entry>> {
    client
        .query_opt(
            log.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND value=$2")
                .as_str(),
            &[&log.id, &value],
        )
        .map_err(classify)?
        .as_ref()
        .map(|row| entry(row, log.hash))
        .transpose()
}

fn find_witness(
    client: &mut impl GenericClient,
    log: Log<'_>,
    witness_id: &str,
    checkpoint_size: u64,
) -> Result<Option<WitnessState>> {
    let size = checkpoint_size.to_string();
    let Some(row) = client
        .query_opt(
            log.sql("SELECT attempts,witness FROM cll_witnesses WHERE log_id=$1 AND witness_id=$2 AND checkpoint_size=$3").as_str(),
            &[&log.id, &witness_id, &size],
        )
        .map_err(classify)?
    else {
        return Ok(None);
    };
    sql::witness_from_row(
        &WitnessRow {
            witness_id: witness_id.to_owned(),
            checkpoint_size: size,
            attempts: column(&row, 0)?,
            json: column(&row, 1)?,
        },
        log.hash,
    )
    .map(Some)
}

fn last_sequence(client: &mut impl GenericClient, log: Log<'_>) -> Result<u64> {
    let row = client
        .query_one(
            log.sql("SELECT MAX(seq) FROM cll_entries WHERE log_id=$1")
                .as_str(),
            &[&log.id],
        )
        .map_err(classify)?;
    let last: Option<i64> = column(&row, 0)?;
    sql::entry_count(last.map(i128::from))
}

/// Appends validated input in a transaction that holds the log's row lock.
fn append_in(
    client: &mut impl GenericClient,
    log: Log<'_>,
    input: &AppendInput,
) -> Result<AppendResult> {
    if let Some(entry) = find_entry(client, log, &input.value)? {
        return Ok(AppendResult {
            entry,
            outcome: AppendOutcome::Idempotent,
        });
    }
    // The next seq comes from the entry rows, never the MMR size.
    let seq = last_sequence(client, log)? + 1;
    if seq > super::MAX_PORTABLE_INTEGER {
        return Err(Error::invalid("entry sequence exceeds the portable range"));
    }
    client
        .execute(
            log.sql("INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES($1,$2,$3,$4)")
                .as_str(),
            &[
                &log.id,
                &(seq as i64),
                &input.value,
                &input.appended_at.to_iso_string()?,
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

fn insert_node(
    client: &mut impl GenericClient,
    log: Log<'_>,
    position: u64,
    node: &[u8],
) -> Result<()> {
    client
        .execute(
            log.sql("INSERT INTO cll_nodes(log_id,position,node) VALUES($1,$2,$3)")
                .as_str(),
            &[&log.id, &(position as i64), &node],
        )
        .map_err(classify)?;
    Ok(())
}

fn insert_witness(client: &mut impl GenericClient, log: Log<'_>, row: &WitnessState) -> Result<()> {
    client
        .execute(
            log.sql("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES($1,$2,$3,$4,$5)").as_str(),
            &[
                &log.id,
                &row.witness_id,
                &row.checkpoint_size.to_string(),
                &i64::from(row.attempts),
                &sql::witness_json(row)?,
            ],
        )
        .map_err(classify)?;
    Ok(())
}

/// The stored state of the log, whose node 0 is in `nodes`: a log in the newer
/// leaf format is stored so that earlier releases cannot load it.
fn state_metadata(
    conn: &mut impl GenericClient,
    log: Log<'_>,
    state: &State,
    nodes: &[Vec<u8>],
) -> Result<Vec<u8>> {
    if log.hash == LogHash::Sha256 && !nodes.is_empty() {
        let first: Option<Vec<u8>> = conn
            .query_opt(
                log.sql("SELECT value FROM cll_entries WHERE log_id=$1 AND seq=1")
                    .as_str(),
                &[&log.id],
            )
            .map_err(classify)?
            .map(|row| column(&row, 0))
            .transpose()?;
        if engine::in_newer_leaf_format(nodes, first.as_deref()) {
            return sql::guarded_metadata_json(state);
        }
    }
    sql::metadata_json(state)
}

fn update_metadata(
    client: &mut impl GenericClient,
    log: Log<'_>,
    state: &State,
    nodes: &[Vec<u8>],
) -> Result<()> {
    let metadata = state_metadata(client, log, state, nodes)?;
    client
        .execute(
            log.sql("UPDATE cll_meta SET state=$1 WHERE log_id=$2")
                .as_str(),
            &[&metadata, &log.id],
        )
        .map_err(classify)?;
    Ok(())
}

fn commit_cll_in(
    client: &mut impl GenericClient,
    log: Log<'_>,
    locked: Option<Vec<u8>>,
    expected_size: u64,
    expected_checkpoint: Option<&[u8]>,
    next: &State,
) -> Result<()> {
    let current = load_state(client, log, locked)?;
    let updated = engine::apply_cll(&current, expected_size, expected_checkpoint, next)?;
    update_metadata(client, log, &updated, &updated.nodes)?;
    let (nodes, witnesses) = sql::added_rows(&current, &updated);
    for (offset, node) in nodes.iter().enumerate() {
        insert_node(client, log, (current.nodes.len() + offset) as u64, node)?;
    }
    for row in witnesses {
        insert_witness(client, log, row)?;
    }
    Ok(())
}

impl PostgresStore {
    /// Creates the schema and the log's metadata row if absent, then
    /// validates the log. Existing records are preserved.
    ///
    /// A new log is a `sha256` log. It never creates a log under an ID the
    /// other hash already uses (`unsupported`).
    pub fn init(url: &str, log_id: &str) -> Result<()> {
        Self::init_with_hash(url, log_id, LogHash::Sha256)
    }

    /// [`PostgresStore::init`] for a log of the hash `hash`: a `sha384` log
    /// gets its own `cll384_*` tables.
    pub fn init_with_hash(url: &str, log_id: &str, hash: LogHash) -> Result<()> {
        let config = parse(url, log_id)?;
        let mut session = connect(&config)?;
        provision(&mut session.client, log_id, hash)?;
        drop(session);
        Self::checked(config, log_id, Some(hash), true)?.close()
    }

    /// Opens and validates an existing log without DDL or data writes.
    /// Reads need only SELECT; writes need the matching grants. The log's
    /// hash is read from the database: `sha256` logs live in the `cll_*`
    /// tables and `sha384` logs in the `cll384_*` tables. An ID in both is
    /// `unsupported`: open one with [`PostgresStore::open_with_hash`].
    pub fn open(url: &str, log_id: &str) -> Result<Self> {
        Self::checked(parse(url, log_id)?, log_id, None, true)
    }

    /// [`PostgresStore::open`] for the log of the hash `hash` only. A log of
    /// the other hash alone under the same ID is `unsupported`, naming the
    /// hash found.
    pub fn open_with_hash(url: &str, log_id: &str, hash: LogHash) -> Result<Self> {
        Self::checked(parse(url, log_id)?, log_id, Some(hash), true)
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
    pub fn open_unvalidated(url: &str, log_id: &str) -> Result<Self> {
        Self::checked(parse(url, log_id)?, log_id, None, false)
    }

    fn checked(
        config: Config,
        log_id: &str,
        want: Option<LogHash>,
        validate: bool,
    ) -> Result<Self> {
        let mut session = connect(&config)?;
        let hash = resolve(&mut session.client, log_id, want, false)?;
        let store = Self {
            session: Mutex::new(Some(session)),
            config,
            owner: Owner::default(),
            log_id: log_id.to_owned(),
            hash,
        };
        store.with(|client, log| {
            if check_schema(client, log.hash)? != SCHEMA.len() {
                return Err(Error::corrupt("missing CLL schema; call init"));
            }
            if validate {
                validate_entries(client, log)
            } else {
                metadata(client, log).map(drop)
            }
        })?;
        if validate {
            store.load_cll()?;
        }
        Ok(store)
    }

    /// The handle's connection, usable, once this thread holds it.
    fn lock(&self) -> Result<MutexGuard<'_, Option<Session>>> {
        self.owner.check_free()?;
        let mut guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        let session = guard.as_mut().ok_or_else(Error::closed)?;
        if session.broken || session.client.is_valid(Duration::from_secs(5)).is_err() {
            *session = connect(&self.config)?;
        }
        Ok(guard)
    }

    /// Runs `operation` on the connection, outside a transaction.
    fn with<T>(&self, operation: impl FnOnce(&mut Client, Log<'_>) -> Result<T>) -> Result<T> {
        let mut guard = self.lock()?;
        let session = guard.as_mut().ok_or_else(Error::closed)?;
        operation(&mut session.client, self.log())
    }

    /// Runs `operation` in a `READ COMMITTED` transaction that locks the log's
    /// row first, committing on success. Dropping an uncommitted transaction
    /// rolls it back.
    fn write<T>(
        &self,
        operation: impl FnOnce(&mut ::postgres::Transaction<'_>, Log<'_>, Vec<u8>) -> Result<T>,
    ) -> Result<T> {
        self.with(|client, log| {
            let mut tx = client
                .build_transaction()
                .isolation_level(IsolationLevel::ReadCommitted)
                .start()
                .map_err(classify)?;
            let locked = lock_log(&mut tx, log)?;
            let value = operation(&mut tx, log, locked)?;
            tx.commit().map_err(classify)?;
            Ok(value)
        })
    }
}

/// Creates all four tables or none: PostgreSQL DDL is transactional, so a
/// database holding only some of them is damaged.
fn provision(client: &mut Client, log_id: &str, hash: LogHash) -> Result<()> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(classify)?;
    tx.execute(LOCK_TIMEOUT, &[]).map_err(classify)?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&SCHEMA_LOCK])
        .map_err(classify)?;
    let hash = resolve(&mut tx, log_id, Some(hash), true)?;
    match check_schema(&mut tx, hash)? {
        0 => {
            for statement in SCHEMA {
                tx.batch_execute(&sql::sql_for(hash, statement))
                    .map_err(classify)?;
            }
        }
        found if found != SCHEMA.len() => {
            return Err(Error::corrupt(format!(
                "only {found} of the CLL tables exist"
            )));
        }
        _ => {}
    }
    tx.execute(
        &sql::sql_for(
            hash,
            "INSERT INTO cll_meta(log_id,state) VALUES($1,$2) ON CONFLICT DO NOTHING",
        ),
        &[&log_id, &sql::metadata_json(&State::default())?],
    )
    .map_err(classify)?;
    tx.commit().map_err(classify)
}

/// Sequences are dense, so the last one is the count, and the primary key
/// answers it without a scan.
impl EntryCounter for PostgresStore {
    fn entry_count(&self) -> Result<u64> {
        self.with(last_sequence)
    }
}

impl EntrySource for PostgresStore {
    fn scan_entries(&self, after_seq: u64, limit: usize) -> Result<Vec<Entry>> {
        self.with(|client, log| {
            engine::validate_scan(after_seq, limit)?;
            client
                .query(
                    log.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND seq>$2 ORDER BY seq LIMIT $3").as_str(),
                    &[&log.id, &(after_seq as i64), &(limit as i64)],
                )
                .map_err(classify)?
                .iter()
                .map(|row| entry(row, log.hash))
                .collect()
        })
    }
}

impl EntryStore for PostgresStore {
    fn append(&self, input: &AppendInput) -> Result<AppendResult> {
        // `closed` comes before argument validation, and both before the lock.
        self.with(|_, log| engine::validate_append(input, log.hash))?;
        self.write(|tx, log, _| append_in(tx, log, input))
    }

    fn get_entry(&self, value: &[u8]) -> Result<Entry> {
        self.with(|client, log| {
            engine::validate_entry_value(value, log.hash)?;
            find_entry(client, log, value)?
                .ok_or_else(|| Error::not_found("no entry holds this value"))
        })
    }
}

impl CheckpointStateStore for PostgresStore {
    fn defaults_to_mmr01(&self) -> bool {
        true
    }

    /// Reads metadata, nodes and witness rows in one consistent read-only
    /// snapshot; never reads entries.
    fn load_cll(&self) -> Result<State> {
        self.with(|client, log| {
            let mut tx = client
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .map_err(classify)?;
            let state = load_state(&mut tx, log, None)?;
            tx.commit().map_err(classify)?;
            Ok(state)
        })
    }

    fn commit_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        next: &State,
    ) -> Result<()> {
        self.write(|tx, log, locked| {
            commit_cll_in(
                tx,
                log,
                Some(locked),
                expected_size,
                expected_checkpoint,
                next,
            )
        })
    }

    /// Reads the metadata row and the rows for the keys in `update` only, so
    /// its cost does not grow with the log's history.
    fn append_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        update: &StateAppend,
    ) -> Result<()> {
        self.write(|tx, log, locked| {
            let current = sql::header_from_metadata(&locked, log.hash)?;
            let row = tx
                .query_one(
                    log.sql("SELECT MAX(position) FROM cll_nodes WHERE log_id=$1")
                        .as_str(),
                    &[&log.id],
                )
                .map_err(classify)?;
            let last: Option<i64> = column(&row, 0)?;
            let last = last
                .map(u64::try_from)
                .transpose()
                .map_err(|_| Error::corrupt("stored node position is negative"))?;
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
                .query_opt(
                    log.sql("SELECT node FROM cll_nodes WHERE log_id=$1 AND position=0")
                        .as_str(),
                    &[&log.id],
                )
                .map_err(classify)?
                .map(|row| column(&row, 0))
                .transpose()?;
            let node0 = node0.or_else(|| update.nodes.first().cloned());
            update_metadata(tx, log, &next, node0.as_slice())?;
            for (offset, node) in update.nodes.iter().enumerate() {
                insert_node(tx, log, current.size + offset as u64, node)?;
            }
            for row in &added {
                insert_witness(tx, log, row)?;
            }
            Ok(())
        })
    }
}

impl WitnessStateStore for PostgresStore {
    fn pending_witnesses(&self, now: Timestamp, limit: usize) -> Result<Vec<WitnessState>> {
        self.with(|client, log| {
            engine::validate_pending_query(now, limit)?;
            let rows = sql::witnesses_from_rows(&witness_rows(client, log)?, log.hash)?;
            engine::pending_witnesses(&rows, now, limit)
        })
    }

    fn pending_witnesses_for(
        &self,
        witness_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<WitnessState>> {
        self.with(|client, log| {
            engine::validate_pending_query_for(witness_id, now, limit)?;
            let rows =
                sql::witnesses_from_rows(&witness_rows_for(client, log, witness_id)?, log.hash)?;
            engine::pending_witnesses_for(&rows, witness_id, now, limit)
        })
    }

    fn get_witness(&self, witness_id: &str, checkpoint_size: u64) -> Result<Option<WitnessState>> {
        self.with(|client, log| {
            engine::validate_witness_key(witness_id, checkpoint_size)?;
            find_witness(client, log, witness_id, checkpoint_size)
        })
    }

    fn commit_witness(&self, expected_attempts: u32, next: &WitnessState) -> Result<()> {
        let next = &engine::stamp_witness(next);
        self.with(|_, log| engine::validate_witness(next, log.hash, ErrorCode::Invalid))?;
        self.write(|tx, log, _| {
            let stored = find_witness(tx, log, &next.witness_id, next.checkpoint_size)?;
            let updated = engine::apply_witness(stored.as_ref(), expected_attempts, next, log.hash)?;
            let changed = tx
                .execute(
                    log.sql("UPDATE cll_witnesses SET attempts=$1,witness=$2 WHERE log_id=$3 AND witness_id=$4 AND checkpoint_size=$5 AND attempts=$6").as_str(),
                    &[
                        &i64::from(updated.attempts),
                        &sql::witness_json(&updated)?,
                        &log.id,
                        &updated.witness_id,
                        &updated.checkpoint_size.to_string(),
                        &i64::from(expected_attempts),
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

/// A [`LogTransaction`] on a [`PostgresStore`]: `READ COMMITTED`, holding the
/// log's `cll_meta` row lock. It holds the handle until it ends, and stays on
/// the thread that began it.
pub struct PostgresTransaction<'a> {
    store: &'a PostgresStore,
    /// `None` once the transaction has ended.
    open: Option<MutexGuard<'a, Option<Session>>>,
    failed: bool,
}

impl std::fmt::Debug for PostgresTransaction<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresTransaction")
            .field("log_id", &self.store.log_id)
            .field("ended", &self.open.is_none())
            .field("failed", &self.failed)
            .finish()
    }
}

impl Transactional for PostgresStore {
    type Transaction<'a> = PostgresTransaction<'a>;

    fn transaction(&self) -> Result<PostgresTransaction<'_>> {
        let mut guard = self.lock()?;
        let session = guard.as_mut().ok_or_else(Error::closed)?;
        session
            .client
            .batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            .map_err(classify)?;
        self.owner.claim();
        let mut transaction = PostgresTransaction {
            store: self,
            open: Some(guard),
            failed: false,
        };
        // Dropping the transaction on failure rolls it back.
        transaction.operation(|client, log| lock_log(client, log).map(drop))?;
        Ok(transaction)
    }
}

/// Whether the session is in a transaction that can still commit. PostgreSQL
/// answers `COMMIT` in a failed transaction by rolling back without an error,
/// and the driver exposes no transaction status, so this sets a savepoint,
/// which fails in a failed transaction and outside one. Releasing it leaves an
/// application savepoint of the same name in place.
fn in_transaction(client: &mut Client) -> Result<bool> {
    match client.batch_execute("SAVEPOINT cll_probe; RELEASE SAVEPOINT cll_probe") {
        Ok(()) => Ok(true),
        Err(error)
            if error.code() == Some(&SqlState::IN_FAILED_SQL_TRANSACTION)
                || error.code() == Some(&SqlState::NO_ACTIVE_SQL_TRANSACTION) =>
        {
            Ok(false)
        }
        Err(error) => Err(classify(error)),
    }
}

impl PostgresTransaction<'_> {
    /// The driver's client, inside the transaction, for the application's own
    /// writes to the same database; `invalid` once the transaction has ended.
    ///
    /// The backend does not watch these statements. Run only statements a
    /// rollback undoes (never `COMMIT`, `ROLLBACK` or `Client::transaction`),
    /// do not change the isolation level, and let a failed statement roll the
    /// transaction back instead of continuing.
    pub fn connection(&mut self) -> Result<&mut Client> {
        self.open
            .as_mut()
            .and_then(|guard| guard.as_mut())
            .map(|session| &mut session.client)
            .ok_or_else(txn::ended)
    }

    fn operation<T>(
        &mut self,
        operation: impl FnOnce(&mut Client, Log<'_>) -> Result<T>,
    ) -> Result<T> {
        let failed = self.failed;
        let log = self.store.log();
        let session = self
            .open
            .as_mut()
            .and_then(|guard| guard.as_mut())
            .ok_or_else(txn::ended)?;
        let client = &mut session.client;
        let result =
            txn::check(failed, || in_transaction(client)).and_then(|()| operation(client, log));
        self.failed |= result.is_err();
        result
    }

    /// Ends the transaction with `statement`, rolling back if it fails.
    fn end(&mut self, statement: &str) -> Result<()> {
        let mut guard = self.open.take().ok_or_else(txn::ended)?;
        self.store.owner.release();
        let session = guard.as_mut().ok_or_else(Error::closed)?;
        session.client.batch_execute(statement).map_err(|error| {
            session.broken = session.client.batch_execute("ROLLBACK").is_err();
            classify(error)
        })
    }
}

impl LogTransaction for PostgresTransaction<'_> {
    fn append(&mut self, input: &AppendInput) -> Result<AppendResult> {
        self.operation(|client, log| {
            engine::validate_append(input, log.hash)?;
            append_in(client, log, input)
        })
    }

    fn commit_cll(
        &mut self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        next: &State,
    ) -> Result<()> {
        self.operation(|client, log| {
            commit_cll_in(client, log, None, expected_size, expected_checkpoint, next)
        })
    }

    fn commit(&mut self) -> Result<()> {
        match self.operation(|_, _| Ok(())) {
            Ok(()) => self.end("COMMIT"),
            Err(error) => {
                if self.open.is_some() {
                    self.end("ROLLBACK")?;
                }
                Err(error)
            }
        }
    }

    fn rollback(&mut self) -> Result<()> {
        self.end("ROLLBACK")
    }
}

impl Drop for PostgresTransaction<'_> {
    fn drop(&mut self) {
        if self.open.is_some() {
            let _ = self.rollback();
        }
    }
}

impl Backend for PostgresStore {
    /// Waits for operations on this handle, then closes its connection.
    /// Repeating it succeeds.
    fn close(&self) -> Result<()> {
        self.owner.check_free()?;
        drop(
            self.session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::conformance::{self, Config as Cases};
    use crate::log::CheckpointState;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// `CLL_POSTGRES_URL`, or `None` to skip locally. In CI (`CI` set) a
    /// missing URL fails.
    fn url() -> Option<String> {
        server(
            std::env::var("CLL_POSTGRES_URL").ok(),
            std::env::var_os("CI").is_some(),
        )
    }

    /// `url` from the environment values, passed in so a test needs no
    /// process-wide change to them.
    fn server(url: Option<String>, ci: bool) -> Option<String> {
        let url = url.filter(|u| !u.is_empty());
        if url.is_none() {
            assert!(!ci, "CI requires CLL_POSTGRES_URL");
            eprintln!("skipping: CLL_POSTGRES_URL is unset");
        }
        url
    }

    #[test]
    fn missing_server_skips_locally() {
        assert_eq!(server(None, false), None);
        assert_eq!(server(Some(String::new()), false), None);
    }

    #[test]
    #[should_panic(expected = "CI requires CLL_POSTGRES_URL")]
    fn missing_server_fails_in_ci() {
        server(None, true);
    }

    /// A log ID no other test or run has used.
    fn log_id(name: &str) -> String {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let next = NEXT.fetch_add(1, Ordering::SeqCst);
        format!("rs-{name}-{}-{millis}-{next}", std::process::id())
    }

    fn open_new(url: &str, log_id: &str) -> PostgresStore {
        PostgresStore::init(url, log_id).unwrap();
        PostgresStore::open(url, log_id).unwrap()
    }

    fn input(byte: u8) -> AppendInput {
        AppendInput {
            value: vec![byte; 32],
            appended_at: Timestamp::parse("2026-09-01T12:00:00.000Z").unwrap(),
        }
    }

    fn checkpointed() -> State {
        State {
            size: 1,
            nodes: vec![vec![0x30; 32]],
            indexed_seq: 1,
            checkpoint: Some(CheckpointState {
                bytes: b"checkpoint-1".to_vec(),
                size: 1,
                indexed_seq: 1,
                peaks: vec![vec![0x30; 32]],
            }),
            ..State::default()
        }
    }

    fn admin(url: &str) -> Client {
        Client::connect(url, NoTls).unwrap()
    }

    fn code<T: std::fmt::Debug>(result: Result<T>) -> ErrorCode {
        result.unwrap_err().code()
    }

    /// Waits until some backend waits for a lock `holder` has.
    fn wait_blocked(admin: &mut Client, holder: i32) {
        for _ in 0..500 {
            let row = admin
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
                    &[&holder],
                )
                .unwrap();
            if row.get::<_, bool>(0) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("no writer is waiting for the lock");
    }

    fn pid(client: &mut Client) -> i32 {
        client
            .query_one("SELECT pg_backend_pid()", &[])
            .unwrap()
            .get(0)
    }

    #[test]
    fn conformance_with_reopen() {
        let Some(url) = url() else { return };
        let current = RefCell::new(String::new());
        let config = Cases::new(|| {
            current.replace(log_id("conformance"));
            open_new(&url, &current.borrow())
        })
        .with_reopen(|store| {
            store.close().unwrap();
            PostgresStore::open(&url, &current.borrow()).unwrap()
        })
        .with_entry_counter();
        let report = conformance::run_with_transactions(config, || {
            PostgresStore::open(&url, &current.borrow()).unwrap()
        });
        report.assert_ok();
        // Only the case for a store without digest append is skipped.
        assert_eq!(report.skipped(), 1, "{report}");
    }

    #[test]
    fn a_waiting_writer_reads_the_committed_sequence() {
        let Some(url) = url() else { return };
        let id = log_id("race");
        let first = open_new(&url, &id);
        let second = PostgresStore::open(&url, &id).unwrap();
        // The backend sets its own isolation level, whatever the session's is.
        second
            .with(|client, _| {
                client
                    .batch_execute("SET default_transaction_isolation='serializable'")
                    .map_err(classify)
            })
            .unwrap();
        let mut transaction = first.transaction().unwrap();
        assert_eq!(transaction.append(&input(1)).unwrap().entry.seq, 1);
        let holder = pid(transaction.connection().unwrap());
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| second.append(&input(2)));
            wait_blocked(&mut admin(&url), holder);
            transaction.commit().unwrap();
            assert_eq!(writer.join().unwrap().unwrap().entry.seq, 2);
        });
    }

    #[test]
    fn commit_witness_waits_for_the_row_lock_too() {
        let Some(url) = url() else { return };
        let id = log_id("witness-lock");
        let first = open_new(&url, &id);
        let second = PostgresStore::open(&url, &id).unwrap();
        let mut transaction = first.transaction().unwrap();
        let holder = pid(transaction.connection().unwrap());
        let witness = WitnessState {
            witness_id: "primary".into(),
            checkpoint_size: 1,
            checkpoint: b"c".to_vec(),
            attempts: 0,
            next_attempt_at: input(1).appended_at,
            receipt: None,
            permanent: false,
            last_error: None,
            marks: Default::default(),
        };
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| second.commit_witness(0, &witness));
            wait_blocked(&mut admin(&url), holder);
            transaction.rollback().unwrap();
            assert_eq!(code(writer.join().unwrap()), ErrorCode::Contention);
        });
    }

    #[test]
    fn the_lock_wait_is_bounded_and_the_handle_is_held() {
        let Some(url) = url() else { return };
        let id = log_id("bounded");
        let first = open_new(&url, &id);
        let second = PostgresStore::open(&url, &id).unwrap();
        second
            .with(|client, _| {
                client
                    .batch_execute("SET lock_timeout='200ms'")
                    .map_err(classify)
            })
            .unwrap();
        let mut transaction = first.transaction().unwrap();
        let client = transaction.connection().unwrap();
        for (setting, want) in [
            ("transaction_isolation", "read committed"),
            ("lock_timeout", "50s"),
        ] {
            let row = client.query_one(&format!("SHOW {setting}"), &[]).unwrap();
            assert_eq!(row.get::<_, String>(0), want);
        }
        assert_eq!(code(second.append(&input(2))), ErrorCode::Contention);
        assert_eq!(code(second.transaction().map(drop)), ErrorCode::Contention);
        assert_eq!(code(first.append(&input(9))), ErrorCode::Invalid);
        assert_eq!(code(first.entry_count()), ErrorCode::Invalid);
        assert_eq!(code(first.close()), ErrorCode::Invalid);
        // Another thread waits for the handle until the transaction is dropped.
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| first.entry_count());
            std::thread::sleep(Duration::from_millis(200));
            assert!(!waiting.is_finished());
            drop(transaction);
            assert_eq!(waiting.join().unwrap().unwrap(), 0);
        });
        assert_eq!(second.append(&input(2)).unwrap().entry.seq, 1);
    }

    #[test]
    fn the_callers_row_commits_and_rolls_back_with_the_log() {
        let Some(url) = url() else { return };
        let mut admin = admin(&url);
        // Concurrent CREATE TABLE IF NOT EXISTS can collide in PostgreSQL.
        let _ = admin.batch_execute("CREATE TABLE IF NOT EXISTS rs_caller_rows (log_id TEXT)");
        for commit in [true, false] {
            let id = log_id("together");
            let store = open_new(&url, &id);
            let reader = PostgresStore::open(&url, &id).unwrap();
            let mut transaction = store.transaction().unwrap();
            transaction
                .connection()
                .unwrap()
                .execute("INSERT INTO rs_caller_rows VALUES($1)", &[&id])
                .unwrap();
            transaction.append(&input(1)).unwrap();
            transaction.commit_cll(0, None, &checkpointed()).unwrap();
            let mut counts = || {
                let rows: i64 = admin
                    .query_one(
                        "SELECT COUNT(*) FROM rs_caller_rows WHERE log_id=$1",
                        &[&id],
                    )
                    .unwrap()
                    .get(0);
                (
                    rows,
                    reader.entry_count().unwrap(),
                    reader.load_cll().unwrap().size,
                )
            };
            assert_eq!(counts(), (0, 0, 0));
            if commit {
                transaction.commit().unwrap();
                assert_eq!(counts(), (1, 1, 1));
            } else {
                transaction.rollback().unwrap();
                assert_eq!(counts(), (0, 0, 0));
            }
        }
    }

    #[test]
    fn a_transaction_the_server_ended_or_failed_cannot_commit() {
        let Some(url) = url() else { return };
        for statement in ["SELECT 1/0", "ROLLBACK", "COMMIT"] {
            let store = open_new(&url, &log_id("ended"));
            let mut transaction = store.transaction().unwrap();
            let _ = transaction.connection().unwrap().batch_execute(statement);
            assert_eq!(code(transaction.commit()), ErrorCode::Contention);
            assert_eq!(store.entry_count().unwrap(), 0);
        }
    }

    #[test]
    fn an_application_constraint_failing_at_commit_is_not_contention() {
        let Some(url) = url() else { return };
        let _ = admin(&url).batch_execute(
            "CREATE TABLE IF NOT EXISTS rs_deferred (n INTEGER, UNIQUE(n) DEFERRABLE INITIALLY DEFERRED)",
        );
        let store = open_new(&url, &log_id("deferred"));
        let mut transaction = store.transaction().unwrap();
        transaction
            .connection()
            .unwrap()
            .batch_execute("INSERT INTO rs_deferred VALUES(1),(1)")
            .unwrap();
        transaction.append(&input(1)).unwrap();
        assert_eq!(code(transaction.commit()), ErrorCode::Storage);
        drop(transaction);
        assert_eq!(store.entry_count().unwrap(), 0);
    }

    #[test]
    fn concurrent_appends_and_reconnect() {
        let Some(url) = url() else { return };
        let id = log_id("concurrent");
        let (first, second) = (open_new(&url, &id), PostgresStore::open(&url, &id).unwrap());
        std::thread::scope(|scope| {
            for n in 1..=20u8 {
                let store = if n % 2 == 0 { &first } else { &second };
                scope.spawn(move || store.append(&input(n)).unwrap());
            }
        });
        let seqs: Vec<u64> = first
            .scan_entries(0, 100)
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(seqs, (1..=20).collect::<Vec<_>>());
        let backend = first.with(|client, _| Ok(pid(client))).unwrap();
        admin(&url)
            .execute("SELECT pg_terminate_backend($1)", &[&backend])
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(first.entry_count().unwrap(), 20);
    }

    #[test]
    fn open_without_validation_skips_the_verification() {
        let Some(url) = url() else { return };
        let id = log_id("unvalidated");
        let store = open_new(&url, &id);
        for n in 1..=3 {
            store.append(&input(n)).unwrap();
        }
        admin(&url)
            .execute(
                "UPDATE cll_entries SET appended_at='bad' WHERE log_id=$1 AND seq=2",
                &[&id],
            )
            .unwrap();
        assert_eq!(code(PostgresStore::open(&url, &id)), ErrorCode::Corrupt);
        let unvalidated = PostgresStore::open_unvalidated(&url, &id).unwrap();
        assert_eq!(unvalidated.append(&input(4)).unwrap().entry.seq, 4);
        assert_eq!(code(unvalidated.get_entry(&[2; 32])), ErrorCode::Corrupt);
        assert_eq!(
            code(PostgresStore::open_unvalidated(&url, "never-provisioned")),
            ErrorCode::Corrupt
        );
    }

    /// The `append_cll` override, which the conformance vectors do not call.
    #[test]
    fn append_cll_adds_only_the_change() {
        let Some(url) = url() else { return };
        let id = log_id("append-cll");
        let store = open_new(&url, &id);
        let full = checkpointed();
        let update = StateAppend {
            nodes: full.nodes.clone(),
            indexed_seq: 1,
            checkpoint: full.checkpoint.clone(),
            witnesses: vec![WitnessState {
                witness_id: "primary".into(),
                checkpoint_size: 1,
                checkpoint: b"checkpoint-1".to_vec(),
                attempts: 0,
                next_attempt_at: input(1).appended_at,
                receipt: None,
                permanent: false,
                last_error: None,
                marks: Default::default(),
            }],
            ..StateAppend::default()
        };
        store.append_cll(0, None, &update).unwrap();
        assert_eq!(
            code(store.append_cll(0, None, &update)),
            ErrorCode::Contention
        );
        let checkpoint = full.checkpoint.as_ref().unwrap().bytes.as_slice();
        let mut conflicting = update.clone();
        conflicting.nodes.clear();
        conflicting.witnesses[0].checkpoint = b"other".to_vec();
        assert_eq!(
            code(store.append_cll(1, Some(checkpoint), &conflicting)),
            ErrorCode::Contention
        );
        // Extending a log inserts after the stored nodes.
        let extension = StateAppend {
            nodes: vec![vec![0x31; 32], vec![0x32; 32]],
            indexed_seq: 2,
            checkpoint: full.checkpoint.clone(),
            ..StateAppend::default()
        };
        store.append_cll(1, Some(checkpoint), &extension).unwrap();
        let loaded = PostgresStore::open(&url, &id).unwrap().load_cll().unwrap();
        assert_eq!(
            loaded.nodes,
            [full.nodes.clone(), extension.nodes.clone()].concat()
        );
        // A store stamps the marks version on a witness row it adds.
        let mut stamped = update.witnesses.clone();
        stamped[0].marks.version = crate::log::WITNESS_MARKS_VERSION;
        assert_eq!(loaded.witnesses, stamped);
    }

    #[test]
    fn schema() {
        let Some(url) = url() else { return };
        // A database of its own, reached by changing the URL's path.
        let name = log_id("schema").replace('-', "_");
        let mut root = admin(&url);
        root.batch_execute(&format!("CREATE DATABASE {name}"))
            .unwrap();
        let (base, _) = url.rsplit_once('/').expect("a URL with a database");
        let own = format!("{base}/{name}");
        let mut database = admin(&own);
        let mut tables = || -> i64 {
            database
                .query_one(
                    "SELECT COUNT(*) FROM pg_tables WHERE tablename LIKE 'cll\\_%'",
                    &[],
                )
                .unwrap()
                .get(0)
        };
        assert_eq!(code(PostgresStore::open(&own, "log")), ErrorCode::Corrupt);
        assert_eq!(
            code(PostgresStore::open_unvalidated(&own, "log")),
            ErrorCode::Corrupt
        );
        assert_eq!(tables(), 0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| PostgresStore::init(&own, "log").unwrap());
            }
        });
        assert_eq!(tables(), 4);
        let mut change = admin(&own);
        change
            .batch_execute("ALTER TABLE cll_nodes SET UNLOGGED")
            .unwrap();
        assert_eq!(code(PostgresStore::init(&own, "log")), ErrorCode::Corrupt);
        assert_eq!(code(PostgresStore::open(&own, "log")), ErrorCode::Corrupt);
        change
            .batch_execute(
                "ALTER TABLE cll_nodes SET LOGGED; ALTER TABLE cll_witnesses RENAME TO set_aside",
            )
            .unwrap();
        assert_eq!(code(PostgresStore::init(&own, "log")), ErrorCode::Corrupt);
        assert_eq!(tables(), 3);
        change
            .batch_execute(
                "ALTER TABLE set_aside RENAME TO cll_witnesses; CREATE SCHEMA first; \
                 CREATE TABLE first.cll_meta (LIKE cll_meta INCLUDING ALL); \
                 INSERT INTO first.cll_meta SELECT * FROM cll_meta",
            )
            .unwrap();
        let split = format!("{own}?options=-c%20search_path%3Dfirst%2Cpublic");
        let error = PostgresStore::open(&split, "log").unwrap_err();
        assert!(error.message().contains("different schemas"), "{error}");
        drop((database, change));
        root.batch_execute(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .unwrap();
    }
}

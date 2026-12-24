package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/backend"
	"github.com/action-state-group/checkpointed-local-log/go/internal/portable"
	"github.com/action-state-group/checkpointed-local-log/go/internal/sqltx"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	modernsqlite "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS cll_meta (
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
);`

// leafTrigger guards the logs in the mmr-profile-01 leaf format, which their
// stored state names. A release that knows only the older leaf rewrites the
// state without the name; refusing that keeps it from signing a checkpoint
// over leaves of both formats. It is made with the first such log's state. The
// hex is the bytes of "leaf":"mmr-profile-01", which hold in any database
// encoding.
const leafTrigger = `
CREATE TRIGGER IF NOT EXISTS cll_meta_leaf BEFORE UPDATE OF state ON cll_meta
WHEN instr(CAST(OLD.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')>0 AND instr(CAST(NEW.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')=0
BEGIN SELECT RAISE(ABORT,'log is in the mmr-profile-01 leaf format: this checkpointed-local-log release cannot write it'); END`

type sharedLock struct {
	mu   sync.Mutex
	refs int
}

var sharedLocks = struct {
	sync.Mutex
	items map[string]*sharedLock
}{items: make(map[string]*sharedLock)}

// Store is a transactional SQLite implementation of cll.Backend.
type Store struct {
	lifecycle sync.RWMutex
	db        *sql.DB
	ref       logRef
	lockKey   string
	shared    *sharedLock
	closed    bool
	// inTx is guarded by lifecycle.
	inTx bool
}

// logRef names a log and carries its hash, which picks the tables it lives in:
// a SHA-256 log uses cll_*, a SHA-384 log cll384_* with 48-byte values.
type logRef struct {
	id   string
	hash cll.Hash
}

var sha384Tables = strings.NewReplacer("cll_meta", "cll384_meta", "cll_entries", "cll384_entries", "cll_nodes", "cll384_nodes", "cll_witnesses", "cll384_witnesses")

// sql rewrites a query over the cll_* tables to the log's own. A SHA-256 log's
// queries are used as written, so its database is what it always was.
func (r logRef) sql(query string) string {
	if r.hash.Normalize() == cll.HashSHA256 {
		return query
	}
	return sha384Tables.Replace(query)
}

func (r logRef) schema() string {
	if r.hash.Normalize() == cll.HashSHA256 {
		return schema
	}
	return sha384Tables.Replace(schema)
}

// Open validates an existing logical log without schema or metadata writes.
// Provision the database and log explicitly with Init before runtime use. The
// log's hash is read from the database: SHA-256 logs live in the cll_* tables
// and SHA-384 logs in the cll384_* tables. If one ID is in both (written by a
// release that did not know cll384_*), Open refuses; use OpenWithHash.
func Open(path, logID string) (*Store, error) {
	return open(path, logID, "", false, true)
}

// OpenWithHash is Open for the log of the hash h only. A log of the other hash
// under the same ID is refused as unsupported, naming the hash found.
func OpenWithHash(path, logID string, h cll.Hash) (*Store, error) {
	if !h.Valid() {
		return nil, fmt.Errorf("%w: unknown log hash %q", cll.ErrInvalid, h)
	}
	return open(path, logID, h.Normalize(), false, true)
}

// OpenUnvalidated is Open without the full validation of the stored state: it
// checks only that the log's metadata exists. Operations still check the rows
// they read, but a gap, or a bad row that none reads, goes unnoticed.
func OpenUnvalidated(path, logID string) (*Store, error) {
	return open(path, logID, "", false, false)
}

// Init provisions the SQLite schema and a SHA-256 logical log explicitly. It
// preserves existing entries and may be retried after a partial initialization
// failure.
func Init(path, logID string) error { return InitWithHash(path, logID, cll.HashSHA256) }

// InitWithHash is Init for a log of the hash h. A SHA-384 log gets its own
// cll384_* tables; a SHA-256 log's tables are the ones that always held it.
// It never creates a log under an ID the other hash already uses.
func InitWithHash(path, logID string, h cll.Hash) error {
	if !h.Valid() {
		return fmt.Errorf("%w: unknown log hash %q", cll.ErrInvalid, h)
	}
	store, err := open(path, logID, h.Normalize(), true, true)
	if err != nil {
		return err
	}
	return store.Close()
}

// Hash is the log hash of the store.
func (s *Store) Hash() cll.Hash { return s.ref.hash.Normalize() }

func open(path, logID string, want cll.Hash, initialize, validate bool) (*Store, error) {
	if path == "" || cll.ValidateIdentifier(logID) != nil {
		return nil, fmt.Errorf("%w: database path and log ID are required", cll.ErrInvalid)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite path: %w", err)
	}
	key := filepath.Clean(absolute) + "\x00" + logID
	lock := acquireShared(key)
	// Only Init writes. An open reads, so it must not wait behind a writer that
	// is waiting for the database's write lock.
	if initialize {
		lock.mu.Lock()
		defer lock.mu.Unlock()
	}
	mode := "rw"
	if initialize {
		mode = "rwc"
	}
	// The settings are DSN parameters so every connection the pool opens has
	// them. synchronous=FULL makes a returned commit durable.
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=" + mode + "&_busy_timeout=5000&_foreign_keys=1&_synchronous=FULL"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		releaseShared(key)
		return nil, err
	}
	db.SetMaxOpenConns(1)
	ref, err := resolveLog(context.Background(), db, logID, want, initialize)
	if err != nil {
		return nil, closeOpenFailure(db, key, err)
	}
	store := &Store{db: db, ref: ref, lockKey: key, shared: lock}
	if initialize {
		if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
			return nil, closeOpenFailure(db, key, classify(err))
		}
		if _, err := db.Exec(ref.schema()); err != nil {
			return nil, closeOpenFailure(db, key, classify(err))
		}
		empty, err := backend.MarshalMetadata(cll.State{})
		if err != nil {
			return nil, closeOpenFailure(db, key, err)
		}
		if _, err := db.Exec(ref.sql("INSERT OR IGNORE INTO cll_meta(log_id,state) VALUES(?,?)"), logID, empty); err != nil {
			return nil, closeOpenFailure(db, key, classify(err))
		}
	}
	check := validateOpenState
	if !validate {
		check = requireLog
	}
	if err := check(context.Background(), db, ref); err != nil {
		return nil, closeOpenFailure(db, key, err)
	}
	return store, nil
}

// resolveLog decides which hash's tables hold the log. Creating (initialize)
// uses want, SHA-256 when empty, and refuses an ID the other hash already
// uses. Opening with want reads only that hash's tables; without it the hash is
// the one found, and an ID found under both is refused.
func resolveLog(ctx context.Context, db *sql.DB, logID string, want cll.Hash, initialize bool) (logRef, error) {
	found := map[cll.Hash]bool{}
	for _, h := range []cll.Hash{cll.HashSHA256, cll.HashSHA384} {
		exists, err := hasLog(ctx, db, logRef{id: logID, hash: h})
		if err != nil {
			return logRef{}, classify(err)
		}
		found[h] = exists
	}
	other := func(h cll.Hash) cll.Hash {
		if h == cll.HashSHA384 {
			return cll.HashSHA256
		}
		return cll.HashSHA384
	}
	if initialize || want != "" {
		if want == "" {
			want = cll.HashSHA256
		}
		if found[other(want)] && !found[want] {
			return logRef{}, cll.UnsupportedHash(other(want), fmt.Sprintf("log %q is a %s log, not %s", logID, other(want), want))
		}
		return logRef{id: logID, hash: want}, nil
	}
	switch {
	case found[cll.HashSHA256] && found[cll.HashSHA384]:
		return logRef{}, cll.UnsupportedHash(cll.HashSHA384, fmt.Sprintf("log %q exists as both a sha256 and a sha384 log; open one with OpenWithHash", logID))
	case found[cll.HashSHA384]:
		return logRef{id: logID, hash: cll.HashSHA384}, nil
	}
	return logRef{id: logID, hash: cll.HashSHA256}, nil
}

// hasLog reports whether the hash's metadata table exists and holds the log.
func hasLog(ctx context.Context, db *sql.DB, ref logRef) (bool, error) {
	var name string
	err := db.QueryRowContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", ref.sql("cll_meta")).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var one int
	err = db.QueryRowContext(ctx, ref.sql("SELECT 1 FROM cll_meta WHERE log_id=?"), ref.id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func validateOpenState(ctx context.Context, db *sql.DB, ref logRef) error {
	return runTransaction(ctx, db, "BEGIN", func(conn *sql.Conn) error {
		if err := validateEntries(ctx, conn, ref); err != nil {
			return err
		}
		_, err := loadState(ctx, conn, ref)
		return err
	})
}

func requireLog(ctx context.Context, db *sql.DB, ref logRef) error {
	return runTransaction(ctx, db, "BEGIN", func(conn *sql.Conn) error {
		return requireMetadata(ctx, conn, ref)
	})
}

func requireMetadata(ctx context.Context, q queryer, ref logRef) error {
	var found int
	err := q.QueryRowContext(ctx, ref.sql("SELECT 1 FROM cll_meta WHERE log_id=?"), ref.id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: missing CLL metadata", cll.ErrCorrupt)
	}
	return err
}

func closeOpenFailure(db *sql.DB, key string, cause error) error {
	closeErr := db.Close()
	releaseShared(key)
	return errors.Join(cause, closeErr)
}

func acquireShared(key string) *sharedLock {
	sharedLocks.Lock()
	defer sharedLocks.Unlock()
	lock := sharedLocks.items[key]
	if lock == nil {
		lock = &sharedLock{}
		sharedLocks.items[key] = lock
	}
	lock.refs++
	return lock
}

func releaseShared(key string) {
	sharedLocks.Lock()
	defer sharedLocks.Unlock()
	lock := sharedLocks.items[key]
	if lock == nil {
		return
	}
	lock.refs--
	if lock.refs == 0 {
		delete(sharedLocks.items, key)
	}
}

type queryer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Store) withRead(ctx context.Context, operation func(queryer) error) error {
	return s.withTransaction(ctx, "BEGIN", func(conn *sql.Conn) error {
		return operation(conn)
	})
}

func (s *Store) withWrite(ctx context.Context, operation func(*sql.Conn) error) error {
	return s.withTransaction(ctx, "BEGIN IMMEDIATE", operation)
}

func (s *Store) withTransaction(ctx context.Context, begin string, operation func(*sql.Conn) error) error {
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	if err := s.usable(); err != nil {
		return err
	}
	// Only writers queue: a writer waiting for the database's write lock must
	// not stop readers, which WAL serves meanwhile.
	if begin != "BEGIN" {
		s.shared.mu.Lock()
		defer s.shared.mu.Unlock()
	}
	return runTransaction(ctx, s.db, begin, operation)
}

// usable reports why the store cannot run an operation; lifecycle is held.
func (s *Store) usable() error {
	if s.closed {
		return cll.ErrClosed
	}
	if s.inTx {
		return fmt.Errorf("%w: a transaction is open on this store", cll.ErrInvalid)
	}
	return nil
}

func (s *Store) reserve() error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	s.inTx = true
	return nil
}

func (s *Store) release() {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	s.inTx = false
}

// Begin implements cll.TransactionalStore with BEGIN IMMEDIATE, which takes the
// database's write lock before any read.
func (s *Store) Begin(ctx context.Context) (cll.Transaction, error) {
	if err := s.reserve(); err != nil {
		return nil, err
	}
	conn, err := s.beginImmediate(ctx)
	if err != nil {
		s.release()
		return nil, err
	}
	return sqltx.New(sqltx.Dialect{
		Handle: conn,
		Alive:  func(ctx context.Context) error { return alive(ctx, conn) },
		Append: func(ctx context.Context, input cll.AppendInput) (cll.AppendResult, error) {
			return appendEntry(ctx, conn, s.ref, input)
		},
		CommitCLL: func(ctx context.Context, size uint64, checkpoint []byte, next cll.State) error {
			return commitState(ctx, conn, s.ref, size, checkpoint, next)
		},
		Commit: func() error {
			if _, err := conn.ExecContext(context.Background(), "COMMIT"); err != nil {
				return errors.Join(err, rollbackConn(conn))
			}
			return conn.Close()
		},
		Rollback: func() error { return rollbackConn(conn) },
		Classify: classify,
		Done:     s.release,
	}), nil
}

func (s *Store) beginImmediate(ctx context.Context) (*sql.Conn, error) {
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, classify(err)
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		// A cancellation can arrive after SQLite took the lock.
		return nil, errors.Join(classify(err), rollbackConn(conn))
	}
	if err := requireMetadata(ctx, conn, s.ref); err != nil {
		return nil, errors.Join(classify(err), rollbackConn(conn))
	}
	return conn, nil
}

// alive reports whether conn is still inside its transaction: SQLite refuses a
// second BEGIN there and leaves the transaction as it was.
func alive(ctx context.Context, conn *sql.Conn) error {
	_, err := conn.ExecContext(ctx, "BEGIN")
	if err == nil {
		ended := fmt.Errorf("%w: the database already ended the transaction", cll.ErrContention)
		_, rollbackErr := conn.ExecContext(context.Background(), "ROLLBACK")
		return errors.Join(ended, rollbackErr)
	}
	if strings.Contains(err.Error(), "within a transaction") {
		return nil
	}
	return classify(err)
}

// rollbackConn rolls back and returns conn to the pool. A connection whose
// rollback cannot be confirmed is discarded instead.
func rollbackConn(conn *sql.Conn) error {
	_, err := conn.ExecContext(context.Background(), "ROLLBACK")
	if err == nil || strings.Contains(err.Error(), "no transaction is active") {
		return conn.Close()
	}
	_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // closes it
	return err
}

func runTransaction(ctx context.Context, db *sql.DB, begin string, operation func(*sql.Conn) error) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return classify(err)
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	if _, err := conn.ExecContext(ctx, begin); err != nil {
		return classify(err)
	}
	committed := false
	defer func() {
		if !committed {
			_, rollbackErr := conn.ExecContext(context.Background(), "ROLLBACK")
			err = errors.Join(err, rollbackErr)
		}
	}()
	if err := operation(conn); err != nil {
		return classify(err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return classify(err)
	}
	committed = true
	return nil
}

// seqColumn reads a stored sequence. SQLite columns are dynamically typed, and
// database/sql would convert a BLOB or TEXT of digits into a number.
type seqColumn uint64

// Scan implements sql.Scanner.
func (c *seqColumn) Scan(source any) error {
	value, ok := source.(int64)
	if !ok || value < 1 || uint64(value) > cll.MaxPortableInteger {
		return fmt.Errorf("%w: stored entry sequence is invalid", cll.ErrCorrupt)
	}
	*c = seqColumn(value)
	return nil
}

// valueColumn reads a stored entry value, which must be a BLOB: database/sql
// would convert TEXT into bytes.
type valueColumn []byte

// Scan implements sql.Scanner.
func (c *valueColumn) Scan(source any) error {
	value, ok := source.([]byte)
	if !ok {
		return fmt.Errorf("%w: stored entry value is not binary", cll.ErrCorrupt)
	}
	*c = append((*c)[:0], value...)
	return nil
}

// attemptsColumn reads a witness row's attempts, which SQLite does not bound.
type attemptsColumn uint32

// Scan implements sql.Scanner.
func (c *attemptsColumn) Scan(source any) error {
	value, ok := source.(int64)
	if !ok || value < 0 || value > math.MaxUint32 {
		return fmt.Errorf("%w: stored witness attempts is invalid", cll.ErrCorrupt)
	}
	*c = attemptsColumn(value)
	return nil
}

// refuseTextValue reports a row holding identity's bytes as TEXT. A lookup by
// BLOB does not match it, so an append would store the identity a second time.
// The unique index serves the query.
func refuseTextValue(ctx context.Context, q queryer, ref logRef, identity []byte) error {
	var found int
	err := q.QueryRowContext(ctx, ref.sql("SELECT 1 FROM cll_entries WHERE log_id=? AND value=CAST(? AS TEXT)"), ref.id, identity).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: stored entry value is not binary", cll.ErrCorrupt)
}

func validateEntries(ctx context.Context, q queryer, ref logRef) (resultErr error) {
	rows, err := q.QueryContext(ctx, ref.sql("SELECT seq,CASE typeof(value) WHEN 'blob' THEN length(value) ELSE -1 END,appended_at FROM cll_entries WHERE log_id=? ORDER BY seq"), ref.id)
	if err != nil {
		return classify(err)
	}
	defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
	expected := uint64(1)
	for rows.Next() {
		var seq seqColumn
		var width int
		var timestamp string
		if err := rows.Scan(&seq, &width, &timestamp); err != nil {
			return err
		}
		if uint64(seq) != expected || width != ref.hash.Width() {
			return fmt.Errorf("%w: stored entries are not dense and valid", cll.ErrCorrupt)
		}
		if _, err := portable.ParseTime(timestamp); err != nil {
			return fmt.Errorf("%w: stored entry time is invalid", cll.ErrCorrupt)
		}
		expected++
	}
	return rows.Err()
}

func loadState(ctx context.Context, q queryer, ref logRef) (cll.State, error) {
	var raw []byte
	if err := q.QueryRowContext(ctx, ref.sql("SELECT state FROM cll_meta WHERE log_id=?"), ref.id).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return cll.State{}, fmt.Errorf("%w: missing CLL metadata", cll.ErrCorrupt)
		}
		return cll.State{}, err
	}
	var wire backend.WireState
	if err := json.Unmarshal(raw, &wire); err != nil {
		return cll.State{}, fmt.Errorf("%w: decode CLL metadata: %v", cll.ErrCorrupt, err)
	}
	wire.Nodes = []string{}
	rows, err := q.QueryContext(ctx, ref.sql("SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position"), ref.id)
	if err != nil {
		return cll.State{}, err
	}
	position := uint64(0)
	for rows.Next() {
		var storedPosition uint64
		var node []byte
		if err := rows.Scan(&storedPosition, &node); err != nil {
			return cll.State{}, closeRows(rows, err)
		}
		if storedPosition != position {
			return cll.State{}, closeRows(rows, fmt.Errorf("%w: stored node positions are not dense", cll.ErrCorrupt))
		}
		wire.Nodes = append(wire.Nodes, base64.StdEncoding.EncodeToString(node))
		position++
	}
	if err := rows.Err(); err != nil {
		return cll.State{}, closeRows(rows, err)
	}
	if err := rows.Close(); err != nil {
		return cll.State{}, err
	}
	wire.Witnesses, err = loadWireWitnesses(ctx, q, ref, "")
	if err != nil {
		return cll.State{}, err
	}
	return backend.StateFromWire(ref.hash, wire)
}

// loadWireWitnesses reads the log's witness rows, or only witnessID's when it
// is not empty (the primary key serves that prefix).
func loadWireWitnesses(ctx context.Context, q queryer, ref logRef, witnessID string) ([]backend.WireWitness, error) {
	query, args := ref.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id"), []any{ref.id}
	if witnessID != "" {
		query, args = ref.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? ORDER BY checkpoint_size"), []any{ref.id, witnessID}
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	witnesses := []backend.WireWitness{}
	for rows.Next() {
		var id, size string
		var attempts attemptsColumn
		var encoded []byte
		if err := rows.Scan(&id, &size, &attempts, &encoded); err != nil {
			return nil, closeRows(rows, err)
		}
		var witness backend.WireWitness
		if err := json.Unmarshal(encoded, &witness); err != nil {
			return nil, closeRows(rows, fmt.Errorf("%w: decode witness row: %v", cll.ErrCorrupt, err))
		}
		if witness.WitnessID != id || witness.CheckpointSize != size || witness.Attempts != uint32(attempts) {
			return nil, closeRows(rows, fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt))
		}
		witnesses = append(witnesses, witness)
	}
	if err := rows.Err(); err != nil {
		return nil, closeRows(rows, err)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return witnesses, nil
}

func closeRows(rows *sql.Rows, cause error) error {
	return errors.Join(cause, rows.Close())
}

func (s *Store) Append(ctx context.Context, input cll.AppendInput) (result cll.AppendResult, err error) {
	err = s.withWrite(ctx, func(conn *sql.Conn) error {
		result, err = appendEntry(ctx, conn, s.ref, input)
		return err
	})
	return result, err
}

// appendEntry appends inside the caller's write transaction.
func appendEntry(ctx context.Context, conn queryer, ref logRef, input cll.AppendInput) (cll.AppendResult, error) {
	var none cll.AppendResult
	if len(input.Value) != ref.hash.Width() || portable.ValidateTime(input.AppendedAt) != nil {
		return none, fmt.Errorf("%w: invalid append input", cll.ErrInvalid)
	}
	if err := refuseTextValue(ctx, conn, ref, input.Value); err != nil {
		return none, err
	}
	var found seqColumn
	var value valueColumn
	var timestamp string
	err := conn.QueryRowContext(ctx, ref.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?"), ref.id, input.Value).Scan(&found, &value, &timestamp)
	if err == nil {
		entry, err := entryFromRow(ref, uint64(found), value, timestamp)
		if err != nil {
			return none, err
		}
		return cll.AppendResult{Entry: entry, Outcome: cll.AppendIdempotent}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return none, err
	}
	count, err := lastSeq(ctx, conn, ref)
	if err != nil {
		return none, err
	}
	seq := count + 1
	if seq > cll.MaxPortableInteger {
		return none, fmt.Errorf("%w: entry sequence exceeds portable range", cll.ErrInvalid)
	}
	timestamp, err = portable.FormatTime(input.AppendedAt)
	if err != nil {
		return none, fmt.Errorf("%w: invalid append time", cll.ErrInvalid)
	}
	if _, err := conn.ExecContext(ctx, ref.sql("INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)"), ref.id, seq, input.Value, timestamp); err != nil {
		return none, err
	}
	return cll.AppendResult{Entry: cll.Entry{Seq: seq, Value: append([]byte(nil), input.Value...), AppendedAt: portable.NormalizeTime(input.AppendedAt)}, Outcome: cll.AppendInserted}, nil
}

// lastSeq is the highest stored sequence, or zero for an empty log.
func lastSeq(ctx context.Context, q queryer, ref logRef) (uint64, error) {
	var last seqColumn
	err := q.QueryRowContext(ctx, ref.sql("SELECT seq FROM cll_entries WHERE log_id=? ORDER BY seq DESC LIMIT 1"), ref.id).Scan(&last)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return uint64(last), err
}

func entryFromRow(ref logRef, seq uint64, value []byte, timestamp string) (cll.Entry, error) {
	if seq == 0 || seq > cll.MaxPortableInteger || len(value) != ref.hash.Width() {
		return cll.Entry{}, fmt.Errorf("%w: stored entry is invalid", cll.ErrCorrupt)
	}
	appendedAt, err := portable.ParseTime(timestamp)
	if err != nil {
		return cll.Entry{}, fmt.Errorf("%w: stored entry time is invalid", cll.ErrCorrupt)
	}
	return cll.Entry{Seq: seq, Value: append([]byte(nil), value...), AppendedAt: appendedAt}, nil
}

func (s *Store) GetEntry(ctx context.Context, identity []byte) (result cll.Entry, err error) {
	err = s.withRead(ctx, func(q queryer) error {
		if len(identity) != s.ref.hash.Width() {
			return fmt.Errorf("%w: entry value has wrong width", cll.ErrInvalid)
		}
		if err := refuseTextValue(ctx, q, s.ref, identity); err != nil {
			return err
		}
		var seq seqColumn
		var value valueColumn
		var timestamp string
		err := q.QueryRowContext(ctx, s.ref.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?"), s.ref.id, identity).Scan(&seq, &value, &timestamp)
		if errors.Is(err, sql.ErrNoRows) {
			return cll.ErrNotFound
		}
		if err != nil {
			return err
		}
		result, err = entryFromRow(s.ref, uint64(seq), value, timestamp)
		return err
	})
	return result, err
}

func (s *Store) ScanEntries(ctx context.Context, afterSeq uint64, limit int) (result []cll.Entry, err error) {
	err = s.withRead(ctx, func(q queryer) (scanErr error) {
		if afterSeq > cll.MaxPortableInteger || limit < 1 || limit > cll.MaxScanLimit {
			return fmt.Errorf("%w: invalid entry scan", cll.ErrInvalid)
		}
		rows, err := q.QueryContext(ctx, s.ref.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?"), s.ref.id, afterSeq, limit)
		if err != nil {
			return err
		}
		defer func() { scanErr = errors.Join(scanErr, rows.Close()) }()
		for rows.Next() {
			var seq seqColumn
			var value valueColumn
			var timestamp string
			if err := rows.Scan(&seq, &value, &timestamp); err != nil {
				return err
			}
			entry, err := entryFromRow(s.ref, uint64(seq), value, timestamp)
			if err != nil {
				return err
			}
			result = append(result, entry)
		}
		return rows.Err()
	})
	return result, err
}

// EntryCount implements cll.EntryCounter. Sequences are dense, so the last
// one is the count, and the primary key answers it without a scan.
func (s *Store) EntryCount(ctx context.Context) (count uint64, err error) {
	err = s.withRead(ctx, func(q queryer) error {
		count, err = lastSeq(ctx, q, s.ref)
		return err
	})
	return count, err
}

func (s *Store) LoadCLL(ctx context.Context) (result cll.State, err error) {
	err = s.withRead(ctx, func(q queryer) error {
		result, err = loadState(ctx, q, s.ref)
		return err
	})
	return result, err
}

func (s *Store) CommitCLL(ctx context.Context, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	return s.withWrite(ctx, func(conn *sql.Conn) error {
		return commitState(ctx, conn, s.ref, expectedSize, expectedCheckpoint, next)
	})
}

// commitState is CommitCLL inside the caller's write transaction.
func commitState(ctx context.Context, conn queryer, ref logRef, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	current, err := loadState(ctx, conn, ref)
	if err != nil {
		return err
	}
	updated, err := backend.ApplyCLL(current, expectedSize, expectedCheckpoint, next)
	if err != nil {
		return err
	}
	metadata, err := stateMetadata(ctx, conn, ref, updated)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, ref.sql("UPDATE cll_meta SET state=? WHERE log_id=?"), metadata, ref.id); err != nil {
		return err
	}
	for position := len(current.Nodes); position < len(updated.Nodes); position++ {
		if _, err := conn.ExecContext(ctx, ref.sql("INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)"), ref.id, position, updated.Nodes[position]); err != nil {
			return err
		}
	}
	existing := make(map[string]struct{}, len(current.Witnesses))
	for _, witness := range current.Witnesses {
		existing[backend.WitnessKey(witness.WitnessID, witness.CheckpointSize)] = struct{}{}
	}
	for _, witness := range updated.Witnesses {
		if _, found := existing[backend.WitnessKey(witness.WitnessID, witness.CheckpointSize)]; found {
			continue
		}
		encoded, err := backend.MarshalWitness(witness)
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, ref.sql("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)"), ref.id, witness.WitnessID, fmt.Sprintf("%d", witness.CheckpointSize), witness.Attempts, encoded); err != nil {
			return err
		}
	}
	return nil
}

// stateMetadata is the stored state of the log, which names the leaf format of
// a log in the newer one, once the trigger that guards such a log exists.
func stateMetadata(ctx context.Context, conn queryer, ref logRef, state cll.State) ([]byte, error) {
	if ref.hash.Normalize() != cll.HashSHA256 || len(state.Nodes) == 0 {
		return backend.MarshalMetadata(state)
	}
	var first []byte
	if err := conn.QueryRowContext(ctx, "SELECT value FROM cll_entries WHERE log_id=? AND seq=1", ref.id).Scan(&first); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if !backend.InNewerLeafFormat(state.Nodes, first) {
		return backend.MarshalMetadata(state)
	}
	if _, err := conn.ExecContext(ctx, leafTrigger); err != nil {
		return nil, err
	}
	return backend.MarshalMetadataWithLeaf(state, mmr.LeafFormatMMR01)
}

func (s *Store) PendingWitnesses(ctx context.Context, now time.Time, limit int) (result []cll.WitnessState, err error) {
	err = s.withRead(ctx, func(q queryer) error {
		// The arguments are checked before the stored rows are read.
		if _, err := backend.New().PendingWitnesses(now, limit); err != nil {
			return err
		}
		witnesses, err := loadWireWitnesses(ctx, q, s.ref, "")
		if err != nil {
			return err
		}
		state, err := backend.StateFromWire(s.ref.hash, backend.WireState{Size: "0", IndexedSeq: "0", Nodes: []string{}, Witnesses: witnesses})
		if err != nil {
			return err
		}
		engine := backend.New()
		if err := engine.Replace(nil, state); err != nil {
			return err
		}
		result, err = engine.PendingWitnesses(now, limit)
		return err
	})
	return result, err
}

func (s *Store) PendingWitnessesFor(ctx context.Context, witnessID string, now time.Time, limit int) (result []cll.WitnessState, err error) {
	err = s.withRead(ctx, func(q queryer) error {
		// The arguments are checked before the stored rows are read.
		if _, err := backend.New().PendingWitnessesFor(witnessID, now, limit); err != nil {
			return err
		}
		witnesses, err := loadWireWitnesses(ctx, q, s.ref, witnessID)
		if err != nil {
			return err
		}
		state, err := backend.StateFromWire(s.ref.hash, backend.WireState{Size: "0", IndexedSeq: "0", Nodes: []string{}, Witnesses: witnesses})
		if err != nil {
			return err
		}
		engine := backend.New()
		if err := engine.Replace(nil, state); err != nil {
			return err
		}
		result, err = engine.PendingWitnessesFor(witnessID, now, limit)
		return err
	})
	return result, err
}

func (s *Store) GetWitness(ctx context.Context, witnessID string, checkpointSize uint64) (result cll.WitnessState, err error) {
	err = s.withRead(ctx, func(q queryer) error {
		if cll.ValidateIdentifier(witnessID) != nil || checkpointSize == 0 {
			return fmt.Errorf("%w: invalid witness key", cll.ErrInvalid)
		}
		var attempts attemptsColumn
		var encoded []byte
		err := q.QueryRowContext(ctx, s.ref.sql("SELECT attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?"), s.ref.id, witnessID, fmt.Sprintf("%d", checkpointSize)).Scan(&attempts, &encoded)
		if errors.Is(err, sql.ErrNoRows) {
			return cll.ErrNotFound
		}
		if err != nil {
			return err
		}
		result, err = backend.UnmarshalWitness(s.ref.hash, encoded)
		if err == nil && (result.Attempts != uint32(attempts) || result.WitnessID != witnessID || result.CheckpointSize != checkpointSize) {
			return fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt)
		}
		return err
	})
	return result, err
}

func (s *Store) CommitWitness(ctx context.Context, expectedAttempts uint32, next cll.WitnessState) error {
	return s.withWrite(ctx, func(conn *sql.Conn) error {
		if err := backend.ValidateWitness(s.ref.hash, backend.StampWitness(next)); err != nil {
			return err
		}
		var id, size string
		var attempts attemptsColumn
		var encodedCurrent []byte
		err := conn.QueryRowContext(ctx, s.ref.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?"), s.ref.id, next.WitnessID, fmt.Sprintf("%d", next.CheckpointSize)).Scan(&id, &size, &attempts, &encodedCurrent)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: witness state changed", cll.ErrContention)
		}
		if err != nil {
			return err
		}
		current, err := backend.UnmarshalWitness(s.ref.hash, encodedCurrent)
		if err != nil {
			return err
		}
		if current.Attempts != uint32(attempts) || current.WitnessID != id || fmt.Sprintf("%d", current.CheckpointSize) != size {
			return fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt)
		}
		updated, err := backend.ApplyWitness(cll.State{Hash: s.ref.hash, Witnesses: []cll.WitnessState{current}}, expectedAttempts, next)
		if err != nil {
			return err
		}
		encoded, err := backend.MarshalWitness(updated.Witnesses[0])
		if err != nil {
			return err
		}
		result, err := conn.ExecContext(ctx, s.ref.sql("UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?"), next.Attempts, encoded, s.ref.id, next.WitnessID, fmt.Sprintf("%d", next.CheckpointSize), expectedAttempts)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("%w: witness CAS failed", cll.ErrContention)
		}
		return nil
	})
}

// Close is idempotent and waits for in-process operations on this handle.
func (s *Store) Close() error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.closed {
		return nil
	}
	if s.inTx {
		return fmt.Errorf("%w: a transaction is open on this store", cll.ErrInvalid)
	}
	err := s.db.Close()
	s.closed = true
	releaseShared(s.lockKey)
	return err
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	var sqliteErr *modernsqlite.Error
	if errors.As(err, &sqliteErr) {
		code := sqliteErr.Code() & 0xff
		if code == 5 || code == 6 {
			return fmt.Errorf("%w: %v", cll.ErrContention, err)
		}
	}
	// A stored value of the wrong type, which only the full validation would
	// otherwise reach first.
	if strings.HasPrefix(err.Error(), "sql: Scan error") {
		return fmt.Errorf("%w: %v", cll.ErrCorrupt, err)
	}
	return err
}

var (
	_ cll.Backend            = (*Store)(nil)
	_ cll.EntryCounter       = (*Store)(nil)
	_ cll.TransactionalStore = (*Store)(nil)
)

// DefaultsToMMR01 makes a runner give a new SHA-256 log the mmr-profile-01
// leaf when its writer names no format (checkpoint.RunnerConfig.LeafFormat).
func (*Store) DefaultsToMMR01() bool { return true }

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
	logID     string
	lockKey   string
	shared    *sharedLock
	closed    bool
	// inTx is guarded by lifecycle.
	inTx bool
}

// Open validates an existing logical log without schema or metadata writes.
// Provision the database and log explicitly with Init before runtime use.
func Open(path, logID string) (*Store, error) {
	return open(path, logID, false, true)
}

// OpenUnvalidated is Open without the full validation of the stored state: it
// checks only that the log's metadata exists. Operations still check the rows
// they read, but a gap, or a bad row that none reads, goes unnoticed.
func OpenUnvalidated(path, logID string) (*Store, error) {
	return open(path, logID, false, false)
}

// Init provisions the SQLite schema and logical log explicitly. It preserves
// existing entries and may be retried after a partial initialization failure.
func Init(path, logID string) error {
	store, err := open(path, logID, true, true)
	if err != nil {
		return err
	}
	return store.Close()
}

func open(path, logID string, initialize, validate bool) (*Store, error) {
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
	store := &Store{db: db, logID: logID, lockKey: key, shared: lock}
	if initialize {
		if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
			return nil, closeOpenFailure(db, key, classify(err))
		}
		if _, err := db.Exec(schema); err != nil {
			return nil, closeOpenFailure(db, key, classify(err))
		}
		empty, err := backend.MarshalMetadata(cll.State{})
		if err != nil {
			return nil, closeOpenFailure(db, key, err)
		}
		if _, err := db.Exec("INSERT OR IGNORE INTO cll_meta(log_id,state) VALUES(?,?)", logID, empty); err != nil {
			return nil, closeOpenFailure(db, key, classify(err))
		}
	}
	check := validateOpenState
	if !validate {
		check = requireLog
	}
	if err := check(context.Background(), db, logID); err != nil {
		return nil, closeOpenFailure(db, key, err)
	}
	return store, nil
}

func validateOpenState(ctx context.Context, db *sql.DB, logID string) error {
	return runTransaction(ctx, db, "BEGIN", func(conn *sql.Conn) error {
		if err := validateEntries(ctx, conn, logID); err != nil {
			return err
		}
		_, err := loadState(ctx, conn, logID)
		return err
	})
}

func requireLog(ctx context.Context, db *sql.DB, logID string) error {
	return runTransaction(ctx, db, "BEGIN", func(conn *sql.Conn) error {
		return requireMetadata(ctx, conn, logID)
	})
}

func requireMetadata(ctx context.Context, q queryer, logID string) error {
	var found int
	err := q.QueryRowContext(ctx, "SELECT 1 FROM cll_meta WHERE log_id=?", logID).Scan(&found)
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
			return appendEntry(ctx, conn, s.logID, input)
		},
		CommitCLL: func(ctx context.Context, size uint64, checkpoint []byte, next cll.State) error {
			return commitState(ctx, conn, s.logID, size, checkpoint, next)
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
	if err := requireMetadata(ctx, conn, s.logID); err != nil {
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
func refuseTextValue(ctx context.Context, q queryer, logID string, identity []byte) error {
	var found int
	err := q.QueryRowContext(ctx, "SELECT 1 FROM cll_entries WHERE log_id=? AND value=CAST(? AS TEXT)", logID, identity).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: stored entry value is not binary", cll.ErrCorrupt)
}

func validateEntries(ctx context.Context, q queryer, logID string) (resultErr error) {
	rows, err := q.QueryContext(ctx, "SELECT seq,CASE typeof(value) WHEN 'blob' THEN length(value) ELSE -1 END,appended_at FROM cll_entries WHERE log_id=? ORDER BY seq", logID)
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
		if uint64(seq) != expected || width != cll.EntryBytes {
			return fmt.Errorf("%w: stored entries are not dense and valid", cll.ErrCorrupt)
		}
		if _, err := portable.ParseTime(timestamp); err != nil {
			return fmt.Errorf("%w: stored entry time is invalid", cll.ErrCorrupt)
		}
		expected++
	}
	return rows.Err()
}

func loadState(ctx context.Context, q queryer, logID string) (cll.State, error) {
	var raw []byte
	if err := q.QueryRowContext(ctx, "SELECT state FROM cll_meta WHERE log_id=?", logID).Scan(&raw); err != nil {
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
	rows, err := q.QueryContext(ctx, "SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position", logID)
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
	wire.Witnesses, err = loadWireWitnesses(ctx, q, logID, "")
	if err != nil {
		return cll.State{}, err
	}
	return backend.StateFromWire(wire)
}

// loadWireWitnesses reads the log's witness rows, or only witnessID's when it
// is not empty (the primary key serves that prefix).
func loadWireWitnesses(ctx context.Context, q queryer, logID, witnessID string) ([]backend.WireWitness, error) {
	query, args := "SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id", []any{logID}
	if witnessID != "" {
		query, args = "SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? ORDER BY checkpoint_size", []any{logID, witnessID}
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
		result, err = appendEntry(ctx, conn, s.logID, input)
		return err
	})
	return result, err
}

// appendEntry appends inside the caller's write transaction.
func appendEntry(ctx context.Context, conn queryer, logID string, input cll.AppendInput) (cll.AppendResult, error) {
	var none cll.AppendResult
	if len(input.Value) != cll.EntryBytes || portable.ValidateTime(input.AppendedAt) != nil {
		return none, fmt.Errorf("%w: invalid append input", cll.ErrInvalid)
	}
	if err := refuseTextValue(ctx, conn, logID, input.Value); err != nil {
		return none, err
	}
	var found seqColumn
	var value valueColumn
	var timestamp string
	err := conn.QueryRowContext(ctx, "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?", logID, input.Value).Scan(&found, &value, &timestamp)
	if err == nil {
		entry, err := entryFromRow(uint64(found), value, timestamp)
		if err != nil {
			return none, err
		}
		return cll.AppendResult{Entry: entry, Outcome: cll.AppendIdempotent}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return none, err
	}
	count, err := lastSeq(ctx, conn, logID)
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
	if _, err := conn.ExecContext(ctx, "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)", logID, seq, input.Value, timestamp); err != nil {
		return none, err
	}
	return cll.AppendResult{Entry: cll.Entry{Seq: seq, Value: append([]byte(nil), input.Value...), AppendedAt: portable.NormalizeTime(input.AppendedAt)}, Outcome: cll.AppendInserted}, nil
}

// lastSeq is the highest stored sequence, or zero for an empty log.
func lastSeq(ctx context.Context, q queryer, logID string) (uint64, error) {
	var last seqColumn
	err := q.QueryRowContext(ctx, "SELECT seq FROM cll_entries WHERE log_id=? ORDER BY seq DESC LIMIT 1", logID).Scan(&last)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return uint64(last), err
}

func entryFromRow(seq uint64, value []byte, timestamp string) (cll.Entry, error) {
	if seq == 0 || seq > cll.MaxPortableInteger || len(value) != cll.EntryBytes {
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
		if len(identity) != cll.EntryBytes {
			return fmt.Errorf("%w: entry value has wrong width", cll.ErrInvalid)
		}
		if err := refuseTextValue(ctx, q, s.logID, identity); err != nil {
			return err
		}
		var seq seqColumn
		var value valueColumn
		var timestamp string
		err := q.QueryRowContext(ctx, "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?", s.logID, identity).Scan(&seq, &value, &timestamp)
		if errors.Is(err, sql.ErrNoRows) {
			return cll.ErrNotFound
		}
		if err != nil {
			return err
		}
		result, err = entryFromRow(uint64(seq), value, timestamp)
		return err
	})
	return result, err
}

func (s *Store) ScanEntries(ctx context.Context, afterSeq uint64, limit int) (result []cll.Entry, err error) {
	err = s.withRead(ctx, func(q queryer) (scanErr error) {
		if afterSeq > cll.MaxPortableInteger || limit < 1 || limit > cll.MaxScanLimit {
			return fmt.Errorf("%w: invalid entry scan", cll.ErrInvalid)
		}
		rows, err := q.QueryContext(ctx, "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?", s.logID, afterSeq, limit)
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
			entry, err := entryFromRow(uint64(seq), value, timestamp)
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
		count, err = lastSeq(ctx, q, s.logID)
		return err
	})
	return count, err
}

func (s *Store) LoadCLL(ctx context.Context) (result cll.State, err error) {
	err = s.withRead(ctx, func(q queryer) error {
		result, err = loadState(ctx, q, s.logID)
		return err
	})
	return result, err
}

func (s *Store) CommitCLL(ctx context.Context, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	return s.withWrite(ctx, func(conn *sql.Conn) error {
		return commitState(ctx, conn, s.logID, expectedSize, expectedCheckpoint, next)
	})
}

// commitState is CommitCLL inside the caller's write transaction.
func commitState(ctx context.Context, conn queryer, logID string, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	current, err := loadState(ctx, conn, logID)
	if err != nil {
		return err
	}
	updated, err := backend.ApplyCLL(current, expectedSize, expectedCheckpoint, next)
	if err != nil {
		return err
	}
	metadata, err := backend.MarshalMetadata(updated)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "UPDATE cll_meta SET state=? WHERE log_id=?", metadata, logID); err != nil {
		return err
	}
	for position := len(current.Nodes); position < len(updated.Nodes); position++ {
		if _, err := conn.ExecContext(ctx, "INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)", logID, position, updated.Nodes[position]); err != nil {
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
		if _, err := conn.ExecContext(ctx, "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)", logID, witness.WitnessID, fmt.Sprintf("%d", witness.CheckpointSize), witness.Attempts, encoded); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) PendingWitnesses(ctx context.Context, now time.Time, limit int) (result []cll.WitnessState, err error) {
	err = s.withRead(ctx, func(q queryer) error {
		// The arguments are checked before the stored rows are read.
		if _, err := backend.New().PendingWitnesses(now, limit); err != nil {
			return err
		}
		witnesses, err := loadWireWitnesses(ctx, q, s.logID, "")
		if err != nil {
			return err
		}
		state, err := backend.StateFromWire(backend.WireState{Size: "0", IndexedSeq: "0", Nodes: []string{}, Witnesses: witnesses})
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
		witnesses, err := loadWireWitnesses(ctx, q, s.logID, witnessID)
		if err != nil {
			return err
		}
		state, err := backend.StateFromWire(backend.WireState{Size: "0", IndexedSeq: "0", Nodes: []string{}, Witnesses: witnesses})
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
		err := q.QueryRowContext(ctx, "SELECT attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?", s.logID, witnessID, fmt.Sprintf("%d", checkpointSize)).Scan(&attempts, &encoded)
		if errors.Is(err, sql.ErrNoRows) {
			return cll.ErrNotFound
		}
		if err != nil {
			return err
		}
		result, err = backend.UnmarshalWitness(encoded)
		if err == nil && (result.Attempts != uint32(attempts) || result.WitnessID != witnessID || result.CheckpointSize != checkpointSize) {
			return fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt)
		}
		return err
	})
	return result, err
}

func (s *Store) CommitWitness(ctx context.Context, expectedAttempts uint32, next cll.WitnessState) error {
	return s.withWrite(ctx, func(conn *sql.Conn) error {
		if err := backend.ValidateWitness(next); err != nil {
			return err
		}
		var id, size string
		var attempts attemptsColumn
		var encodedCurrent []byte
		err := conn.QueryRowContext(ctx, "SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?", s.logID, next.WitnessID, fmt.Sprintf("%d", next.CheckpointSize)).Scan(&id, &size, &attempts, &encodedCurrent)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: witness state changed", cll.ErrContention)
		}
		if err != nil {
			return err
		}
		current, err := backend.UnmarshalWitness(encodedCurrent)
		if err != nil {
			return err
		}
		if current.Attempts != uint32(attempts) || current.WitnessID != id || fmt.Sprintf("%d", current.CheckpointSize) != size {
			return fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt)
		}
		updated, err := backend.ApplyWitness(cll.State{Witnesses: []cll.WitnessState{current}}, expectedAttempts, next)
		if err != nil {
			return err
		}
		encoded, err := backend.MarshalWitness(updated.Witnesses[0])
		if err != nil {
			return err
		}
		result, err := conn.ExecContext(ctx, "UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?", next.Attempts, encoded, s.logID, next.WitnessID, fmt.Sprintf("%d", next.CheckpointSize), expectedAttempts)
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

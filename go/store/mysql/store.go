package mysql

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/backend"
	"github.com/action-state-group/checkpointed-local-log/go/internal/portable"
	"github.com/action-state-group/checkpointed-local-log/go/internal/sqltx"
	mysqldriver "github.com/go-sql-driver/mysql"
)

// schemaStatements are the DDL of a SHA-256 log's tables; a SHA-384 log's are
// the same with cll384_* names and 48-byte values (see logRef.schema).
var schemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS cll_meta (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin PRIMARY KEY,
  state LONGBLOB NOT NULL
) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  seq BIGINT UNSIGNED NOT NULL,
  value BINARY(32) NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE KEY uq_cll_entry(log_id, value)
) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  position BIGINT UNSIGNED NOT NULL,
  node BINARY(32) NOT NULL,
  PRIMARY KEY(log_id, position)
) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  witness_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  checkpoint_size VARCHAR(32) NOT NULL,
  attempts INT UNSIGNED NOT NULL,
  witness LONGBLOB NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
) ENGINE=InnoDB`,
}

// logRef names a log and carries its hash, which picks the tables it lives in:
// a SHA-256 log uses cll_*, a SHA-384 log cll384_* with 48-byte values.
type logRef struct {
	id   string
	hash cll.Hash
}

var sha384Tables = strings.NewReplacer(
	"cll_meta", "cll384_meta", "cll_entries", "cll384_entries", "cll_nodes", "cll384_nodes",
	"cll_witnesses", "cll384_witnesses", "uq_cll_entry", "uq_cll384_entry", "BINARY(32)", "BINARY(48)")

// sql rewrites a statement over the cll_* tables to the log's own. A SHA-256
// log's statements are used as written, so its database is what it always was.
func (r logRef) sql(query string) string {
	if r.hash.Normalize() == cll.HashSHA256 {
		return query
	}
	return sha384Tables.Replace(query)
}

func (r logRef) statements() []string {
	result := make([]string, len(schemaStatements))
	for index, statement := range schemaStatements {
		result[index] = r.sql(statement)
	}
	return result
}

// Store is a MySQL 8 implementation of cll.Backend.
type Store struct {
	lifecycle sync.RWMutex
	db        *sql.DB
	ref       logRef
	closed    bool
	// inTx is guarded by lifecycle.
	inTx bool
}

// Hash is the log hash of the store.
func (s *Store) Hash() cll.Hash { return s.ref.hash.Normalize() }

// Init explicitly provisions the shared MySQL schema and an empty SHA-256
// logical log. Existing records are preserved. MySQL DDL is not transactional,
// so retrying Init after a partial failure is supported. Runtime readers
// should use Open.
func Init(ctx context.Context, dsn, logID string) error {
	return InitWithHash(ctx, dsn, logID, cll.HashSHA256)
}

// InitWithHash is Init for a log of the hash h. A SHA-384 log gets its own
// cll384_* tables; a SHA-256 log's tables are the ones that always held it.
// It never creates a log under an ID the other hash already uses.
func InitWithHash(ctx context.Context, dsn, logID string, h cll.Hash) (err error) {
	if !h.Valid() {
		return fmt.Errorf("%w: unknown log hash %q", cll.ErrInvalid, h)
	}
	db, err := openDatabase(ctx, dsn, logID)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	ref := logRef{id: logID, hash: h.Normalize()}
	if _, err := resolveLog(ctx, db, logID, ref.hash, true); err != nil {
		return err
	}
	// Refuse a table of another engine before creating the missing ones.
	if err := checkSchema(ctx, db, ref, false); err != nil {
		return err
	}
	for _, statement := range ref.statements() {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return classify(err)
		}
	}
	if err := checkSchema(ctx, db, ref, true); err != nil {
		return err
	}
	empty, err := backend.MarshalMetadata(cll.State{})
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, ref.sql("INSERT IGNORE INTO cll_meta(log_id,state) VALUES(?,?)"), logID, empty); err != nil {
		return classify(err)
	}
	// After the insert, so that two concurrent calls that differ only in case
	// cannot both succeed.
	if err := checkSpelling(ctx, db, ref); err != nil {
		return err
	}
	if err := validateEntries(ctx, db, ref); err != nil {
		return err
	}
	store := &Store{db: db, ref: ref}
	return store.readState(ctx, func(cll.State) error { return nil })
}

// Open opens and validates an existing logical log without DDL or data writes.
// An absent schema or log, or a table not on InnoDB, is an error; provision
// with Init first. SELECT-only credentials suffice for reads. Mutating methods
// need separate SQL grants. The log's hash is read from the database: SHA-256
// logs live in the cll_* tables and SHA-384 logs in the cll384_* tables. If one
// ID is in both (written by a release that did not know cll384_*), Open
// refuses; use OpenWithHash.
func Open(ctx context.Context, dsn, logID string) (*Store, error) {
	return open(ctx, dsn, logID, "", true)
}

// OpenWithHash is Open for the log of the hash h only. A log of the other hash
// under the same ID is refused as unsupported, naming the hash found.
func OpenWithHash(ctx context.Context, dsn, logID string, h cll.Hash) (*Store, error) {
	if !h.Valid() {
		return nil, fmt.Errorf("%w: unknown log hash %q", cll.ErrInvalid, h)
	}
	return open(ctx, dsn, logID, h.Normalize(), true)
}

// OpenUnvalidated is Open without the full validation of the stored state: it
// checks only the tables' engine and that the log's metadata exists.
// Operations still check the rows they read, but a gap, or a bad row that none reads, goes unnoticed.
func OpenUnvalidated(ctx context.Context, dsn, logID string) (*Store, error) {
	return open(ctx, dsn, logID, "", false)
}

func open(ctx context.Context, dsn, logID string, want cll.Hash, validate bool) (*Store, error) {
	db, err := openDatabase(ctx, dsn, logID)
	if err != nil {
		return nil, err
	}
	ref, err := resolveLog(ctx, db, logID, want, false)
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	store := &Store{db: db, ref: ref}
	if err := checkSchema(ctx, db, ref, true); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := checkSpelling(ctx, db, ref); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if !validate {
		if err := requireMetadata(ctx, db, ref.sql("SELECT 1 FROM cll_meta WHERE log_id=?"), ref); err != nil {
			return nil, errors.Join(classify(err), db.Close())
		}
		return store, nil
	}
	if err := validateEntries(ctx, db, ref); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := store.readState(ctx, func(cll.State) error { return nil }); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return store, nil
}

// resolveLog decides which hash's tables hold the log. Creating (initialize)
// uses want and refuses an ID the other hash already uses. Opening with want
// reads only that hash's tables; without it the hash is the one found, and an
// ID found under both is refused.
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
	err := db.QueryRowContext(ctx, "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?", ref.sql("cll_meta")).Scan(&name)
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

// checkSchema refuses a cll_* table that is not on InnoDB, whose transactions
// and REPEATABLE READ snapshots the backend relies on. requireAll also refuses
// a missing table.
func checkSchema(ctx context.Context, q queryer, ref logRef, requireAll bool) (resultErr error) {
	tables := []string{ref.sql("cll_meta"), ref.sql("cll_entries"), ref.sql("cll_nodes"), ref.sql("cll_witnesses")}
	rows, err := q.QueryContext(ctx, "SELECT table_name,engine FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN (?,?,?,?)",
		tables[0], tables[1], tables[2], tables[3])
	if err != nil {
		return classify(err)
	}
	defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
	found := map[string]bool{}
	for rows.Next() {
		var name string
		var engine sql.NullString // NULL for a view
		if err := rows.Scan(&name, &engine); err != nil {
			return classify(err)
		}
		if engine.String != "InnoDB" {
			if !engine.Valid {
				engine.String = "none"
			}
			return fmt.Errorf("%w: table %s has engine %s, not InnoDB", cll.ErrCorrupt, name, engine.String)
		}
		found[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return classify(err)
	}
	for _, name := range tables {
		if requireAll && !found[name] {
			return fmt.Errorf("%w: missing table %s", cll.ErrCorrupt, name)
		}
	}
	return nil
}

// checkSpelling refuses a log ID whose stored row differs from it: tables made
// before their ID columns took utf8mb4_bin compare IDs without case, so "DEMO"
// would read and write the log "demo".
func checkSpelling(ctx context.Context, q queryer, ref logRef) error {
	var stored string
	err := q.QueryRowContext(ctx, ref.sql("SELECT log_id FROM cll_meta WHERE log_id=?"), ref.id).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return classify(err)
	}
	if stored != ref.id {
		return fmt.Errorf("%w: log ID %q matches the stored log %q only without case", cll.ErrInvalid, ref.id, stored)
	}
	return nil
}

func requireMetadata(ctx context.Context, q queryer, query string, ref logRef) error {
	var found int
	err := q.QueryRowContext(ctx, query, ref.id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: missing CLL metadata", cll.ErrCorrupt)
	}
	return err
}

// openDatabase owns connection validation but never initializes stored state.
func openDatabase(ctx context.Context, dsn, logID string) (*sql.DB, error) {
	if dsn == "" || cll.ValidateIdentifier(logID) != nil {
		return nil, fmt.Errorf("%w: DSN and log ID are required", cll.ErrInvalid)
	}
	config, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("%w: DSN: %v", cll.ErrInvalid, err)
	}
	// Compare-and-set updates check the affected-row count. MySQL counts only
	// changed rows by default, so an update that rewrites a row with identical
	// values would look like a lost race; count matched rows instead, as the
	// TypeScript and Python drivers do.
	config.ClientFoundRows = true
	// Every connection: statements outside a transaction commit by themselves,
	// and COMMIT starts no new one. A transaction the server ended is then
	// detectable, whatever the DSN or the server's defaults say.
	if config.Params == nil {
		config.Params = map[string]string{}
	}
	config.Params["autocommit"] = "1"
	config.Params["completion_type"] = "'NO_CHAIN'"
	connector, err := mysqldriver.NewConnector(config)
	if err != nil {
		return nil, fmt.Errorf("%w: DSN: %v", cll.ErrInvalid, err)
	}
	db := sql.OpenDB(connector)
	if err := db.PingContext(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

type queryer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func validateEntries(ctx context.Context, q queryer, ref logRef) (resultErr error) {
	rows, err := q.QueryContext(ctx, ref.sql("SELECT seq,OCTET_LENGTH(value),appended_at FROM cll_entries WHERE log_id=? ORDER BY seq"), ref.id)
	if err != nil {
		return classify(err)
	}
	defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
	expected := uint64(1)
	for rows.Next() {
		var seq uint64
		var width int
		var timestamp string
		if err := rows.Scan(&seq, &width, &timestamp); err != nil {
			return err
		}
		if seq != expected || seq > cll.MaxPortableInteger || width != ref.hash.Width() {
			return fmt.Errorf("%w: stored entries are not dense and valid", cll.ErrCorrupt)
		}
		if _, err := portable.ParseTime(timestamp); err != nil {
			return fmt.Errorf("%w: stored entry time is invalid", cll.ErrCorrupt)
		}
		expected++
	}
	return rows.Err()
}

func loadState(ctx context.Context, q queryer, ref logRef, forUpdate bool) (cll.State, error) {
	query := ref.sql("SELECT state FROM cll_meta WHERE log_id=?")
	if forUpdate {
		query += " FOR UPDATE"
	}
	var raw []byte
	if err := q.QueryRowContext(ctx, query, ref.id).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return cll.State{}, fmt.Errorf("%w: missing CLL metadata", cll.ErrCorrupt)
		}
		return cll.State{}, err
	}
	wire, err := backend.UnmarshalMetadata(raw)
	if err != nil {
		return cll.State{}, err
	}
	wire.Nodes = []string{}
	rows, err := q.QueryContext(ctx, ref.sql("SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position"), ref.id)
	if err != nil {
		return cll.State{}, err
	}
	position := uint64(0)
	for rows.Next() {
		var stored uint64
		var node []byte
		if err := rows.Scan(&stored, &node); err != nil {
			return cll.State{}, closeRows(rows, err)
		}
		if stored != position {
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
		var attempts uint32
		var encoded []byte
		if err := rows.Scan(&id, &size, &attempts, &encoded); err != nil {
			return nil, closeRows(rows, err)
		}
		// A column that compares without case also matches other spellings.
		if witnessID != "" && id != witnessID {
			continue
		}
		var witness backend.WireWitness
		if err := json.Unmarshal(encoded, &witness); err != nil {
			return nil, closeRows(rows, fmt.Errorf("%w: decode witness row: %v", cll.ErrCorrupt, err))
		}
		if witness.WitnessID != id || witness.CheckpointSize != size || witness.Attempts != attempts {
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

func (s *Store) write(ctx context.Context, operation func(*sql.Tx) error) (err error) {
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	if err := s.usable(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return classify(err)
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	if err := operation(tx); err != nil {
		return classify(err)
	}
	if err := tx.Commit(); err != nil {
		return classify(err)
	}
	committed = true
	return nil
}

func (s *Store) readState(ctx context.Context, operation func(cll.State) error) (err error) {
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	if err := s.usable(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return classify(err)
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	state, err := loadState(ctx, tx, s.ref, false)
	if err != nil {
		return classify(err)
	}
	if err := operation(state); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return classify(err)
	}
	committed = true
	return nil
}

func (s *Store) read(ctx context.Context, operation func(queryer) error) error {
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	if err := s.usable(); err != nil {
		return err
	}
	return classify(operation(s.db))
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

// Begin implements cll.TransactionalStore: a READ COMMITTED transaction that
// locks the log's cll_meta row before any read.
func (s *Store) Begin(ctx context.Context) (cll.Transaction, error) {
	if err := s.reserve(); err != nil {
		return nil, err
	}
	transaction, err := s.begin(ctx)
	if err != nil {
		s.release()
		return nil, err
	}
	return transaction, nil
}

// begin runs the transaction's statements on one connection, not through
// sql.Tx, which would end the transaction when Begin's context does.
func (s *Store) begin(ctx context.Context) (cll.Transaction, error) {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	// Unique, so the probe never replaces a savepoint of the application's.
	savepoint := fmt.Sprintf("cll_probe_%x", random)
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, classify(err)
	}
	if err := lockLog(ctx, conn, s.ref); err != nil {
		// A cancelled statement closes the connection, so rollback may too.
		_ = rollbackConn(conn)
		return nil, classify(err)
	}
	return sqltx.New(sqltx.Dialect{
		Handle: conn,
		Alive:  func(ctx context.Context) error { return alive(ctx, conn, savepoint) },
		Append: func(ctx context.Context, input cll.AppendInput) (cll.AppendResult, error) {
			return appendEntry(ctx, conn, s.ref, input, false)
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

// lockLog starts a READ COMMITTED transaction and locks the log's row.
func lockLog(ctx context.Context, conn *sql.Conn, ref logRef) error {
	// SET TRANSACTION applies to the next transaction only.
	for _, statement := range []string{"SET TRANSACTION ISOLATION LEVEL READ COMMITTED", "START TRANSACTION"} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return requireMetadata(ctx, conn, ref.sql("SELECT 1 FROM cll_meta WHERE log_id=? FOR UPDATE"), ref)
}

// rollbackConn rolls back and returns conn to the pool. A connection whose
// rollback cannot be confirmed is discarded instead.
func rollbackConn(conn *sql.Conn) error {
	_, err := conn.ExecContext(context.Background(), "ROLLBACK")
	if err == nil {
		return conn.Close()
	}
	_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // closes it
	return err
}

// alive reports whether conn is still a transaction on the server: outside one,
// the savepoint is gone as soon as its statement ends.
func alive(ctx context.Context, conn *sql.Conn, savepoint string) error {
	if _, err := conn.ExecContext(ctx, "SAVEPOINT "+savepoint); err != nil {
		return classify(err)
	}
	_, err := conn.ExecContext(ctx, "RELEASE SAVEPOINT "+savepoint)
	var mysqlErr *mysqldriver.MySQLError
	if errors.As(err, &mysqlErr) && mysqlErr.Number == 1305 {
		return fmt.Errorf("%w: the database already ended the transaction", cll.ErrContention)
	}
	return classify(err)
}

func lockMetadata(ctx context.Context, tx queryer, ref logRef) error {
	var ignored []byte
	return tx.QueryRowContext(ctx, ref.sql("SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE"), ref.id).Scan(&ignored)
}

func (s *Store) Append(ctx context.Context, input cll.AppendInput) (result cll.AppendResult, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		result, err = appendEntry(ctx, tx, s.ref, input, true)
		return err
	})
	return result, err
}

// appendEntry appends inside the caller's write transaction. lock first takes
// the log's cll_meta row lock, after validating input.
func appendEntry(ctx context.Context, tx queryer, ref logRef, input cll.AppendInput, lock bool) (cll.AppendResult, error) {
	var none cll.AppendResult
	if len(input.Value) != ref.hash.Width() || portable.ValidateTime(input.AppendedAt) != nil {
		return none, fmt.Errorf("%w: invalid append input", cll.ErrInvalid)
	}
	if lock {
		if err := lockMetadata(ctx, tx, ref); err != nil {
			return none, err
		}
	}
	var seq uint64
	var value []byte
	var timestamp string
	err := tx.QueryRowContext(ctx, ref.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?"), ref.id, input.Value).Scan(&seq, &value, &timestamp)
	if err == nil {
		entry, err := entryFromRow(ref, seq, value, timestamp)
		if err != nil {
			return none, err
		}
		return cll.AppendResult{Entry: entry, Outcome: cll.AppendIdempotent}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return none, err
	}
	count, err := lastSeq(ctx, tx, ref)
	if err != nil {
		return none, err
	}
	seq = count + 1
	if seq > cll.MaxPortableInteger {
		return none, fmt.Errorf("%w: entry sequence exceeds portable range", cll.ErrInvalid)
	}
	timestamp, err = portable.FormatTime(input.AppendedAt)
	if err != nil {
		return none, fmt.Errorf("%w: invalid append time", cll.ErrInvalid)
	}
	if _, err := tx.ExecContext(ctx, ref.sql("INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)"), ref.id, seq, input.Value, timestamp); err != nil {
		return none, err
	}
	return cll.AppendResult{Entry: cll.Entry{Seq: seq, Value: append([]byte(nil), input.Value...), AppendedAt: portable.NormalizeTime(input.AppendedAt)}, Outcome: cll.AppendInserted}, nil
}

// lastSeq is the highest stored sequence, or zero for an empty log.
func lastSeq(ctx context.Context, q queryer, ref logRef) (uint64, error) {
	var maximum sql.NullInt64
	if err := q.QueryRowContext(ctx, ref.sql("SELECT MAX(seq) FROM cll_entries WHERE log_id=?"), ref.id).Scan(&maximum); err != nil {
		return 0, err
	}
	if !maximum.Valid {
		return 0, nil
	}
	if maximum.Int64 < 1 || uint64(maximum.Int64) > cll.MaxPortableInteger {
		return 0, fmt.Errorf("%w: stored entry sequence is out of range", cll.ErrCorrupt)
	}
	return uint64(maximum.Int64), nil
}

func (s *Store) GetEntry(ctx context.Context, identity []byte) (result cll.Entry, err error) {
	err = s.read(ctx, func(q queryer) error {
		if len(identity) != s.ref.hash.Width() {
			return fmt.Errorf("%w: entry value has wrong width", cll.ErrInvalid)
		}
		var seq uint64
		var value []byte
		var timestamp string
		err := q.QueryRowContext(ctx, s.ref.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?"), s.ref.id, identity).Scan(&seq, &value, &timestamp)
		if errors.Is(err, sql.ErrNoRows) {
			return cll.ErrNotFound
		}
		if err != nil {
			return err
		}
		result, err = entryFromRow(s.ref, seq, value, timestamp)
		return err
	})
	return result, err
}

func (s *Store) ScanEntries(ctx context.Context, afterSeq uint64, limit int) (result []cll.Entry, err error) {
	err = s.read(ctx, func(q queryer) (scanErr error) {
		if afterSeq > cll.MaxPortableInteger || limit < 1 || limit > cll.MaxScanLimit {
			return fmt.Errorf("%w: invalid entry scan", cll.ErrInvalid)
		}
		rows, err := q.QueryContext(ctx, s.ref.sql("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?"), s.ref.id, afterSeq, limit)
		if err != nil {
			return err
		}
		defer func() { scanErr = errors.Join(scanErr, rows.Close()) }()
		for rows.Next() {
			var seq uint64
			var value []byte
			var timestamp string
			if err := rows.Scan(&seq, &value, &timestamp); err != nil {
				return err
			}
			entry, err := entryFromRow(s.ref, seq, value, timestamp)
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
	err = s.read(ctx, func(q queryer) error {
		count, err = lastSeq(ctx, q, s.ref)
		return err
	})
	return count, err
}

func (s *Store) LoadCLL(ctx context.Context) (result cll.State, err error) {
	err = s.readState(ctx, func(state cll.State) error { result = state; return nil })
	return result, err
}

func (s *Store) CommitCLL(ctx context.Context, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		return commitState(ctx, tx, s.ref, expectedSize, expectedCheckpoint, next)
	})
}

// stateMetadata is the stored state of the log, in the form older releases
// cannot load once the log is in the mmr-profile-01 leaf format.
func stateMetadata(ctx context.Context, q queryer, ref logRef, state cll.State) ([]byte, error) {
	if ref.hash.Normalize() != cll.HashSHA256 || len(state.Nodes) == 0 {
		return backend.MarshalMetadata(state)
	}
	var first []byte
	if err := q.QueryRowContext(ctx, ref.sql("SELECT value FROM cll_entries WHERE log_id=? AND seq=1"), ref.id).Scan(&first); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if !backend.InNewerLeafFormat(state.Nodes, first) {
		return backend.MarshalMetadata(state)
	}
	return backend.MarshalGuardedMetadata(state)
}

// commitState is CommitCLL inside the caller's write transaction.
func commitState(ctx context.Context, tx queryer, ref logRef, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	current, err := loadState(ctx, tx, ref, true)
	if err != nil {
		return err
	}
	updated, err := backend.ApplyCLL(current, expectedSize, expectedCheckpoint, next)
	if err != nil {
		return err
	}
	metadata, err := stateMetadata(ctx, tx, ref, updated)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, ref.sql("UPDATE cll_meta SET state=? WHERE log_id=?"), metadata, ref.id); err != nil {
		return err
	}
	for position := len(current.Nodes); position < len(updated.Nodes); position++ {
		if _, err := tx.ExecContext(ctx, ref.sql("INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)"), ref.id, position, updated.Nodes[position]); err != nil {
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
		if _, err := tx.ExecContext(ctx, ref.sql("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)"), ref.id, witness.WitnessID, fmt.Sprintf("%d", witness.CheckpointSize), witness.Attempts, encoded); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) PendingWitnesses(ctx context.Context, now time.Time, limit int) (result []cll.WitnessState, err error) {
	err = s.read(ctx, func(q queryer) error {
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
	err = s.read(ctx, func(q queryer) error {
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
	err = s.read(ctx, func(q queryer) error {
		if cll.ValidateIdentifier(witnessID) != nil || checkpointSize == 0 {
			return fmt.Errorf("%w: invalid witness key", cll.ErrInvalid)
		}
		var id string
		var attempts uint32
		var encoded []byte
		err := q.QueryRowContext(ctx, s.ref.sql("SELECT witness_id,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?"), s.ref.id, witnessID, fmt.Sprintf("%d", checkpointSize)).Scan(&id, &attempts, &encoded)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && id != witnessID) {
			return cll.ErrNotFound
		}
		if err != nil {
			return err
		}
		result, err = backend.UnmarshalWitness(s.ref.hash, encoded)
		if err == nil && (result.Attempts != attempts || result.WitnessID != witnessID || result.CheckpointSize != checkpointSize) {
			return fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt)
		}
		return err
	})
	return result, err
}

func (s *Store) CommitWitness(ctx context.Context, expectedAttempts uint32, next cll.WitnessState) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := backend.ValidateWitness(s.ref.hash, backend.StampWitness(next)); err != nil {
			return err
		}
		var id, size string
		var attempts uint32
		var encodedCurrent []byte
		err := tx.QueryRowContext(ctx, s.ref.sql("SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?"), s.ref.id, next.WitnessID, fmt.Sprintf("%d", next.CheckpointSize)).Scan(&id, &size, &attempts, &encodedCurrent)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && id != next.WitnessID) {
			return fmt.Errorf("%w: witness state changed", cll.ErrContention)
		}
		if err != nil {
			return err
		}
		current, err := backend.UnmarshalWitness(s.ref.hash, encodedCurrent)
		if err != nil {
			return err
		}
		if current.Attempts != attempts || current.WitnessID != id || fmt.Sprintf("%d", current.CheckpointSize) != size {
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
		result, err := tx.ExecContext(ctx, s.ref.sql("UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?"), next.Attempts, encoded, s.ref.id, next.WitnessID, fmt.Sprintf("%d", next.CheckpointSize), expectedAttempts)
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

// Close is idempotent and waits for operations on this handle.
func (s *Store) Close() error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.closed {
		return nil
	}
	if s.inTx {
		return fmt.Errorf("%w: a transaction is open on this store", cll.ErrInvalid)
	}
	s.closed = true
	return s.db.Close()
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	var mysqlErr *mysqldriver.MySQLError
	if errors.As(err, &mysqlErr) && (mysqlErr.Number == 1062 || mysqlErr.Number == 1205 || mysqlErr.Number == 1213) {
		return fmt.Errorf("%w: %v", cll.ErrContention, err)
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

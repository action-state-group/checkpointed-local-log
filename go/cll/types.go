package cll

import (
	"context"
	"database/sql"
	"time"
)

const (
	// EntryBytes is the width of every opaque identity in a SHA-256 log, the
	// default; a SHA-384 log takes 48 (Hash.Width).
	EntryBytes = 32
	// MaxWitnesses bounds one pending-witness query and one checkpoint fanout.
	MaxWitnesses = 32
	// MaxCheckpointBytes bounds checkpoint state stored by a backend.
	MaxCheckpointBytes = 64 << 10
	// MaxJournalEventBytes bounds one encoded JSONL mutation.
	MaxJournalEventBytes = 4 << 20
	// MaxWitnessResponseBytes bounds witness receipts and HTTP responses.
	MaxWitnessResponseBytes = 2 << 20
	// MaxIdentifierBytes bounds portable log and witness identifiers.
	MaxIdentifierBytes = 191
	// MaxReasonBytes bounds persisted operational error text.
	MaxReasonBytes = 4096
	// DefaultScanLimit is the default checkpoint-runner entry batch size.
	DefaultScanLimit = 100
	// MaxScanLimit bounds a single entry scan.
	MaxScanLimit = 1000
	// MaxPortableInteger is JavaScript Number.MAX_SAFE_INTEGER.
	MaxPortableInteger = uint64(9007199254740991)
	// MinPortableUnixMillis and MaxPortableUnixMillis are ECMAScript Date bounds.
	MinPortableUnixMillis = int64(-8640000000000000)
	MaxPortableUnixMillis = int64(8640000000000000)
)

// AppendOutcome describes whether Append inserted or found an identity.
type AppendOutcome string

const (
	AppendInserted   AppendOutcome = "inserted"
	AppendIdempotent AppendOutcome = "idempotent"
)

// Entry is one dense, 1-based log entry containing an opaque identity.
type Entry struct {
	Seq        uint64
	Value      []byte
	AppendedAt time.Time
}

// Clone returns an entry whose value does not alias the original.
func (e Entry) Clone() Entry {
	e.Value = append([]byte(nil), e.Value...)
	return e
}

// AppendInput is the application-supplied identity and observation time.
type AppendInput struct {
	Value      []byte
	AppendedAt time.Time
}

// AppendResult returns the durable entry and idempotency outcome.
type AppendResult struct {
	Entry   Entry
	Outcome AppendOutcome
}

// WitnessReceiptState is the optional verified witness receipt projection.
type WitnessReceiptState struct {
	Bytes           []byte
	EntryHash       string
	EntryHashScheme string
	LeafIndex       *int64
	TreeSize        *int64
}

// WitnessState is the durable delivery state for one witness and checkpoint.
type WitnessState struct {
	WitnessID      string
	CheckpointSize uint64
	Checkpoint     []byte
	Attempts       uint32
	NextAttemptAt  time.Time
	Receipt        *WitnessReceiptState
	Permanent      bool
	LastError      string
	// Marks is the structured outcome beside LastError: a caller sets and
	// reads it without touching the cause text. A row written before Marks
	// existed reads with the zero value.
	Marks WitnessMarks
}

// WitnessMarksVersion is the Version a store stamps on every witness row it
// writes. A row with Version 0 predates Marks.
const WitnessMarksVersion uint32 = 1

// MaxMarkNames bounds WitnessMarks.Names.
const MaxMarkNames = 8

// MaxMarksReasonBytes bounds WitnessMarks.Reason.
const MaxMarksReasonBytes = 256

// WitnessMarks is the structured delivery outcome of one witness row. Names
// are portable identifiers without duplicates, stored sorted.
type WitnessMarks struct {
	// Version is stamped by the store on write; a caller may leave it 0.
	Version    uint32
	Names      []string
	HTTPStatus uint16
	// Tip is the witness tip the caller recorded; nil means none.
	Tip *WitnessTip
	// TimedOutAt is when the delivery timed out, UTC.
	TimedOutAt *time.Time
	// Reason is a bounded cause, at most MaxMarksReasonBytes bytes.
	Reason string
}

// WitnessTip is a witness's tip: a tree size (0 allowed) and its root as
// lowercase hex of the log hash width.
type WitnessTip struct {
	Size uint64
	Root string
}

// CheckpointState is the latest durable checkpoint tuple.
type CheckpointState struct {
	Bytes      []byte
	Size       uint64
	IndexedSeq uint64
	Peaks      [][]byte
}

// State is the complete restartable MMR, checkpoint, and witness state.
type State struct {
	// Hash is the log hash, SHA-256 when empty. It never changes for a log: a
	// commit that carries another hash is refused.
	Hash           Hash
	Size           uint64
	Nodes          [][]byte
	IndexedSeq     uint64
	FirstPendingAt *time.Time
	Checkpoint     *CheckpointState
	Witnesses      []WitnessState
}

// The interfaces below implement the CLL backend contract in
// docs/backend-contract.md, which defines their operations, error codes and
// storage formats for every language.

// EntrySource exposes bounded entries after a dense sequence position.
type EntrySource interface {
	ScanEntries(context.Context, uint64, int) ([]Entry, error)
}

// EntryCounter reports the number of entries in the log. Sequences are dense
// and 1-based, so the count is also the last sequence.
type EntryCounter interface {
	EntryCount(context.Context) (uint64, error)
}

// EntryStore is the entry log: it appends opaque identities and looks them up.
type EntryStore interface {
	EntrySource
	Append(context.Context, AppendInput) (AppendResult, error)
	GetEntry(context.Context, []byte) (Entry, error)
}

// CheckpointStateStore persists append-only CLL state with compare-and-set.
type CheckpointStateStore interface {
	LoadCLL(context.Context) (State, error)
	CommitCLL(context.Context, uint64, []byte, State) error
}

// WitnessStateStore persists independent witness-delivery state. GetWitness
// returns ErrNotFound for an absent key.
type WitnessStateStore interface {
	PendingWitnesses(context.Context, time.Time, int) ([]WitnessState, error)
	PendingWitnessesFor(context.Context, string, time.Time, int) ([]WitnessState, error)
	GetWitness(context.Context, string, uint64) (WitnessState, error)
	CommitWitness(context.Context, uint32, WitnessState) error
}

// CheckpointStore is the narrow backend surface used by checkpoint runners.
type CheckpointStore interface {
	EntrySource
	CheckpointStateStore
	WitnessStateStore
}

// SQLHandle runs an application's own statements inside a Transaction.
type SQLHandle interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Transaction is one database transaction that holds the log's write lock, so
// an application commits its own rows together with the log. A failed Append or
// CommitCLL leaves it able only to roll back (later calls return ErrInvalid).
// A transaction the database ended itself, such as a deadlock victim, returns
// ErrContention and writes nothing. It is never retried by the backend.
type Transaction interface {
	Append(context.Context, AppendInput) (AppendResult, error)
	CommitCLL(context.Context, uint64, []byte, State) error
	// Handle runs the application's own statements in the transaction, which
	// the backend does not watch. Use it and the other methods one at a time
	// and close every result set before Commit or Rollback. Run only statements
	// a rollback undoes (never COMMIT, ROLLBACK, on PostgreSQL PREPARE
	// TRANSACTION, or on MySQL one that commits implicitly, such as DDL), do
	// not change the session's settings, and roll the transaction back when a
	// statement of yours fails.
	Handle() SQLHandle
	// Commit makes every write visible together. It rolls back and returns an
	// error when the transaction cannot commit. Durability depends on the
	// server: on MySQL innodb_flush_log_at_trx_commit=1 and, with replication,
	// sync_binlog=1; on PostgreSQL fsync=on and synchronous_commit=on.
	Commit() error
	// Rollback discards every write. After the transaction ended it does
	// nothing, so it is safe to defer.
	Rollback() error
}

// TransactionalStore is the optional transaction capability of a SQL backend.
// While a transaction is open, every other operation on the same store,
// another Begin and Close return ErrInvalid. The context applies to Begin only,
// and does not cut short its wait behind other writers of the same process.
type TransactionalStore interface {
	Begin(context.Context) (Transaction, error)
}

// Backend is the complete generic persistence contract.
type Backend interface {
	EntryStore
	CheckpointStateStore
	WitnessStateStore
	Close() error
}

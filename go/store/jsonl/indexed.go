package jsonl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/backend"
	"github.com/action-state-group/checkpointed-local-log/go/internal/portable"

	_ "modernc.org/sqlite"
)

// indexVersion is the layout of the index file; an index of another version is
// rebuilt from the journal.
const indexVersion = 2

const indexSchema = `
CREATE TABLE meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL,
  journal_path TEXT NOT NULL,
  journal_version INTEGER NOT NULL,
  hash TEXT NOT NULL,
  covered INTEGER NOT NULL,
  last_offset INTEGER NOT NULL,
  last_digest BLOB NOT NULL,
  entries INTEGER NOT NULL,
  state BLOB NOT NULL
);
CREATE TABLE entries (seq INTEGER PRIMARY KEY, value BLOB NOT NULL UNIQUE, appended_at TEXT NOT NULL);
CREATE TABLE nodes (position INTEGER PRIMARY KEY, node BLOB NOT NULL);
CREATE TABLE witnesses (witness_id TEXT NOT NULL, checkpoint_size INTEGER NOT NULL, witness BLOB NOT NULL, PRIMARY KEY (witness_id, checkpoint_size));`

// errStaleIndex is an index that does not describe the journal beside it.
var errStaleIndex = errors.New("stale JSONL index")

// Indexed is a JSONL journal opened through a derived SQLite index, so that
// opening it and appending to it do not cost in proportion to its length. The
// journal is the same as Store's and stays the only source of truth: the index
// is derived from it.
//
// Open checks that the journal still holds the last line the index covers, at
// the same place, and reads only what follows it. It does not read earlier
// lines: a change to one of them goes unnoticed until Open (the full replay)
// reads the journal, or the index is rebuilt. The index has the journal's
// directory's trust and is not authenticated.
//
// The index belongs to one journal, by its absolute path. indexPath and the
// names derived from it (.new, .lock, -journal, -wal, -shm) are the index's own; delete
// the index only while no handle is open.
type Indexed struct {
	mu     sync.Mutex
	log    *Store // the journal file and its writer; its engine is unused
	lock   *os.File
	path   string // the journal's absolute path
	db     *sql.DB
	hash   cll.Hash
	count  uint64
	end    int64
	closed bool
}

var (
	_ cll.Backend      = (*Indexed)(nil)
	_ cll.EntryCounter = (*Indexed)(nil)
)

// OpenIndexed opens an existing journal under its writer lock, using and
// maintaining the index at indexPath. A missing, unreadable or stale index is
// rebuilt by the full validating replay. Like Open, it refuses a missing
// journal and an incomplete final line.
func OpenIndexed(path, indexPath string) (*Indexed, error) {
	if path == "" || indexPath == "" {
		return nil, fmt.Errorf("%w: journal and index paths are required", cll.ErrInvalid)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open JSONL journal: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("%w: JSONL backend already has a writer", cll.ErrContention), file.Close())
	}
	s := &Indexed{log: &Store{file: file, engine: backend.New(), version: schemaVersion}}
	indexPath, err = s.claim(path, indexPath)
	if err != nil {
		return nil, errors.Join(err, s.release())
	}
	if err := s.load(indexPath); err != nil {
		if !errors.Is(err, errStaleIndex) {
			return nil, errors.Join(err, s.release())
		}
		if err := s.rebuild(indexPath); err != nil {
			return nil, errors.Join(err, s.release())
		}
	}
	return s, nil
}

// claim refuses index names that are the journal itself, then takes the
// index's lock, so that two journals cannot write one index.
// It returns the index path with its directory's links resolved, the one path
// the checks, the lock, SQLite and a rebuild all use.
func (s *Indexed) claim(path, indexPath string) (string, error) {
	absolute, err := resolve(path)
	if err != nil {
		return "", err
	}
	if indexPath, err = resolve(indexPath); err != nil {
		return "", err
	}
	s.path = absolute
	journal, err := s.log.file.Stat()
	if err != nil {
		return "", err
	}
	for _, suffix := range []string{"", ".new", ".new-journal", ".new-wal", ".new-shm", ".lock", "-journal", "-wal", "-shm"} {
		name := indexPath + suffix
		info, err := os.Stat(name)
		if name == absolute || (err == nil && os.SameFile(info, journal)) {
			return "", fmt.Errorf("%w: the index path would overwrite the journal", cll.ErrInvalid)
		}
	}
	// SQLite follows a link and names its own files after the target.
	if linked, err := os.Lstat(indexPath); err == nil && linked.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: the index path is a symbolic link", cll.ErrInvalid)
	}
	lock, err := os.OpenFile(indexPath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return "", errors.Join(fmt.Errorf("%w: JSONL index is in use", cll.ErrContention), lock.Close())
	}
	s.lock = lock
	return indexPath, nil
}

// resolve makes path absolute with its directory's links followed, as the
// system follows them: filepath.Abs alone would drop "link/.." as text.
func resolve(path string) (string, error) {
	directory, name := filepath.Split(path)
	if directory == "" {
		directory = "."
	}
	directory, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return "", err
	}
	return filepath.Abs(filepath.Join(directory, name))
}

func openIndexDB(path string) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// The journal is durable before the index is written, and a lost index
	// write is replayed from the journal, so the index need not be synced.
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: "_pragma=synchronous(NORMAL)&_pragma=journal_mode(WAL)"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// load adopts an index that still describes the journal and applies the
// entries appended after it.
func (s *Indexed) load(indexPath string) (result error) {
	if _, err := os.Stat(indexPath); err != nil {
		return errStaleIndex
	}
	db, err := openIndexDB(indexPath)
	if err != nil {
		return errStaleIndex
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, db.Close())
		}
	}()
	var version, journalVersion int
	var hash, journalPath string
	var covered, lastOffset int64
	var digest []byte
	var count uint64
	row := db.QueryRow("SELECT version,journal_path,journal_version,hash,covered,last_offset,last_digest,entries FROM meta WHERE id=1")
	if err := row.Scan(&version, &journalPath, &journalVersion, &hash, &covered, &lastOffset, &digest, &count); err != nil {
		return errStaleIndex
	}
	info, err := s.log.file.Stat()
	if err != nil {
		return err
	}
	h := cll.Hash(hash)
	if version != indexVersion || journalPath != s.path || !h.Valid() || (journalVersion != versionFor(h) && (journalVersion != schemaVersionLeaf || h != cll.HashSHA256)) ||
		lastOffset < 0 || covered <= lastOffset || covered > info.Size() || covered-lastOffset > cll.MaxJournalEventBytes+1 {
		return errStaleIndex
	}
	line := make([]byte, covered-lastOffset)
	if _, err := s.log.file.ReadAt(line, lastOffset); err != nil {
		return err
	}
	if sum := sha256.Sum256(line); !bytes.Equal(sum[:], digest) || line[len(line)-1] != '\n' {
		return errStaleIndex
	}
	var header lineHeader
	if err := json.Unmarshal(line, &header); err != nil || header.Version != journalVersion {
		return errStaleIndex
	}
	// The sequence the next append takes must follow the last one indexed.
	var last uint64
	if err := db.QueryRow("SELECT COALESCE(MAX(seq),0) FROM entries").Scan(&last); err != nil || last != count {
		return errStaleIndex
	}
	s.db, s.hash, s.count, s.end = db, h, count, covered
	s.log.version = journalVersion
	return s.replayTail(info.Size())
}

// replayTail applies the appends the journal holds past the index, left by a
// crash or by a writer that keeps no index. Any other event is rare enough to
// rebuild for.
func (s *Indexed) replayTail(size int64) error {
	if size == s.end {
		return nil
	}
	data, err := io.ReadAll(io.NewSectionReader(s.log.file, s.end, size-s.end))
	if err != nil {
		return fmt.Errorf("read JSONL journal: %w", err)
	}
	for len(data) > 0 {
		n := bytes.IndexByte(data, '\n')
		if n < 0 {
			return fmt.Errorf("%w: incomplete JSONL tail; call Init to recover", cll.ErrCorrupt)
		}
		// The full replay's line checks; a line that fails them is left to it
		// to report.
		if n > cll.MaxJournalEventBytes || !utf8.Valid(data[:n]) {
			return errStaleIndex
		}
		var header lineHeader
		if err := json.Unmarshal(data[:n], &header); err != nil {
			return errStaleIndex
		}
		var item event
		if err := json.Unmarshal(data[:n], &item); err != nil || item.Version != s.log.version || item.Type != "entry.append" || item.Entry == nil {
			return errStaleIndex
		}
		entry, err := backend.EntryFromWire(s.hash, *item.Entry)
		if err != nil || entry.Seq != s.count+1 || len(entry.Value) != s.hash.Width() {
			return errStaleIndex
		}
		if err := s.indexEntry(entry, data[:n+1]); err != nil {
			return errStaleIndex
		}
		data = data[n+1:]
	}
	return nil
}

// indexEntry records one appended entry and the journal line that holds it.
func (s *Indexed) indexEntry(entry cll.Entry, line []byte) error {
	appendedAt, err := portable.FormatTime(entry.AppendedAt)
	if err != nil {
		return err
	}
	return s.update(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO entries VALUES (?,?,?)", int64(entry.Seq), entry.Value, appendedAt); err != nil {
			return err
		}
		return cover(tx, s.end, line, entry.Seq)
	}, len(line), entry.Seq)
}

func cover(tx *sql.Tx, offset int64, line []byte, count uint64) error {
	sum := sha256.Sum256(line)
	_, err := tx.Exec("UPDATE meta SET covered=?,last_offset=?,last_digest=?,entries=? WHERE id=1", offset+int64(len(line)), offset, sum[:], int64(count))
	return err
}

func (s *Indexed) update(write func(*sql.Tx) error, lineLength int, count uint64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := write(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.end += int64(lineLength)
	s.count = count
	return nil
}

// rebuild replays the whole journal, as Open does, and writes a new index
// beside it, renaming it into place once complete.
func (s *Indexed) rebuild(indexPath string) (result error) {
	if _, err := s.log.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	full := &Store{file: s.log.file, engine: backend.New(), version: schemaVersion}
	if err := full.replay(false); err != nil {
		return err
	}
	if !full.initialized {
		return fmt.Errorf("%w: missing JSONL initialization; call Init", cll.ErrCorrupt)
	}
	end, lastOffset, line, err := lastLine(s.log.file)
	if err != nil {
		return err
	}
	temporary := indexPath + ".new"
	for _, path := range []string{temporary, temporary + "-wal", temporary + "-shm", indexPath, indexPath + "-wal", indexPath + "-shm"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := writeIndex(temporary, s.path, full, end, lastOffset, line); err != nil {
		return err
	}
	if err := os.Rename(temporary, indexPath); err != nil {
		return err
	}
	if s.db, err = openIndexDB(indexPath); err != nil {
		return err
	}
	s.log.version, s.hash, s.count, s.end = full.version, full.engine.Hash(), full.engine.EntryCount(), end
	return nil
}

// lastLine returns the journal's length and its last line, which is complete
// once replay has accepted the journal.
func lastLine(file *os.File) (end, offset int64, line []byte, err error) {
	info, err := file.Stat()
	if err != nil {
		return 0, 0, nil, err
	}
	end = info.Size()
	start := max(end-cll.MaxJournalEventBytes-2, 0)
	tail := make([]byte, end-start)
	if _, err := file.ReadAt(tail, start); err != nil {
		return 0, 0, nil, err
	}
	i := bytes.LastIndexByte(tail[:len(tail)-1], '\n') + 1
	return end, start + int64(i), tail[i:], nil
}

func writeIndex(path, journal string, full *Store, end, lastOffset int64, line []byte) (result error) {
	// Created first so the index is no more readable than the journal.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	db, err := openIndexDB(path)
	if err != nil {
		return err
	}
	// Closing the last connection folds the WAL into the file.
	defer func() { result = errors.Join(result, db.Close()) }()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if result != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.Exec(indexSchema); err != nil {
		return err
	}
	state := full.engine.SharedState()
	metadata, err := backend.MarshalMetadata(state)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(line)
	if _, err := tx.Exec("INSERT INTO meta VALUES (1,?,?,?,?,?,?,?,?,?)", indexVersion, journal, full.version, string(full.engine.Hash()), end, lastOffset, sum[:], int64(full.engine.EntryCount()), metadata); err != nil {
		return err
	}
	insert, err := tx.Prepare("INSERT INTO entries VALUES (?,?,?)")
	if err != nil {
		return err
	}
	for _, entry := range full.engine.Entries() {
		appendedAt, err := portable.FormatTime(entry.AppendedAt)
		if err != nil {
			return err
		}
		if _, err := insert.Exec(int64(entry.Seq), entry.Value, appendedAt); err != nil {
			return err
		}
	}
	if err := writeState(tx, 0, state.Nodes, state.Witnesses); err != nil {
		return err
	}
	return tx.Commit()
}

// writeState adds the nodes from position first on and writes the witnesses.
func writeState(tx *sql.Tx, first int, nodes [][]byte, witnesses []cll.WitnessState) error {
	for i := first; i < len(nodes); i++ {
		if _, err := tx.Exec("INSERT INTO nodes VALUES (?,?)", i, nodes[i]); err != nil {
			return err
		}
	}
	for _, witness := range witnesses {
		encoded, err := backend.MarshalWitness(witness)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT OR REPLACE INTO witnesses VALUES (?,?,?)", witness.WitnessID, int64(witness.CheckpointSize), encoded); err != nil {
			return err
		}
	}
	return nil
}

func (s *Indexed) usable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed {
		return cll.ErrClosed
	}
	return nil
}

func (s *Indexed) Append(ctx context.Context, input cll.AppendInput) (cll.AppendResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var none cll.AppendResult
	if err := s.usable(ctx); err != nil {
		return none, err
	}
	// The engine of an empty log validates the input and normalizes the entry;
	// the sequence is the index's.
	result, err := backend.NewWithHash(s.hash).Append(input)
	if err != nil {
		return none, err
	}
	existing, err := s.entry("value=?", input.Value)
	if err == nil {
		return cll.AppendResult{Entry: existing, Outcome: cll.AppendIdempotent}, nil
	}
	if !errors.Is(err, cll.ErrNotFound) {
		return none, err
	}
	if s.count >= cll.MaxPortableInteger {
		return none, fmt.Errorf("%w: entry sequence exceeds portable range", cll.ErrInvalid)
	}
	result.Entry.Seq = s.count + 1
	wire, err := backend.EntryToWire(result.Entry)
	if err != nil {
		return none, err
	}
	line, err := s.journal(event{Version: s.log.version, Type: "entry.append", Entry: &wire})
	if err != nil {
		return none, err
	}
	if err := s.indexEntry(result.Entry, line); err != nil {
		return none, s.abandon(err)
	}
	return result, nil
}

// journal appends the event and returns the line written.
func (s *Indexed) journal(item event) ([]byte, error) {
	encoded, err := json.Marshal(item)
	if err != nil {
		return nil, fmt.Errorf("encode JSONL event: %w", err)
	}
	if err := s.log.appendEvent(item); err != nil {
		if s.log.closed {
			// A failed rollback closed the journal: release the index too.
			s.closed = true
			return nil, errors.Join(err, s.db.Close(), s.lock.Close())
		}
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// abandon closes a store whose journal holds an event its index does not: the
// next open replays it.
func (s *Indexed) abandon(cause error) error {
	s.closed = true
	return errors.Join(fmt.Errorf("JSONL event is written but not indexed; reopen the log: %w", cause), s.release())
}

func (s *Indexed) entry(where string, arg any) (cll.Entry, error) {
	var seq uint64
	var value []byte
	var timestamp string
	err := s.db.QueryRow("SELECT seq,value,appended_at FROM entries WHERE "+where, arg).Scan(&seq, &value, &timestamp)
	if errors.Is(err, sql.ErrNoRows) {
		return cll.Entry{}, cll.ErrNotFound
	}
	if err != nil {
		return cll.Entry{}, err
	}
	appendedAt, err := portable.ParseTime(timestamp)
	if err != nil || len(value) != s.hash.Width() {
		return cll.Entry{}, fmt.Errorf("%w: indexed entry is invalid", cll.ErrCorrupt)
	}
	return cll.Entry{Seq: seq, Value: value, AppendedAt: appendedAt}, nil
}

func (s *Indexed) GetEntry(ctx context.Context, value []byte) (cll.Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return cll.Entry{}, err
	}
	if len(value) != s.hash.Width() {
		return cll.Entry{}, fmt.Errorf("%w: entry value has wrong width", cll.ErrInvalid)
	}
	return s.entry("value=?", value)
}

func (s *Indexed) ScanEntries(ctx context.Context, afterSeq uint64, limit int) (result []cll.Entry, resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return nil, err
	}
	if afterSeq > cll.MaxPortableInteger || limit < 1 || limit > cll.MaxScanLimit {
		return nil, fmt.Errorf("%w: invalid entry scan", cll.ErrInvalid)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT seq,value,appended_at FROM entries WHERE seq>? ORDER BY seq LIMIT ?", int64(afterSeq), limit)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
	result = []cll.Entry{}
	for rows.Next() {
		var entry cll.Entry
		var timestamp string
		if err := rows.Scan(&entry.Seq, &entry.Value, &timestamp); err != nil {
			return nil, err
		}
		if entry.AppendedAt, err = portable.ParseTime(timestamp); err != nil {
			return nil, fmt.Errorf("%w: indexed entry is invalid", cll.ErrCorrupt)
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

// EntryCount implements cll.EntryCounter.
func (s *Indexed) EntryCount(ctx context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return 0, err
	}
	return s.count, nil
}

// metadata reads the state without its nodes and witnesses.
func (s *Indexed) metadata() (backend.WireState, error) {
	var raw []byte
	var wire backend.WireState
	if err := s.db.QueryRow("SELECT state FROM meta WHERE id=1").Scan(&raw); err != nil {
		return wire, err
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return wire, fmt.Errorf("%w: decode CLL metadata: %v", cll.ErrCorrupt, err)
	}
	wire.Nodes, wire.Witnesses = []string{}, []backend.WireWitness{}
	return wire, nil
}

// LatestCheckpoint returns the last committed checkpoint, or nil when there is
// none, without loading the log's nodes.
func (s *Indexed) LatestCheckpoint(ctx context.Context) (*cll.CheckpointState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return nil, err
	}
	wire, err := s.metadata()
	if err != nil {
		return nil, err
	}
	// Decoded without validating the sizes, which count the nodes not loaded.
	state, err := backend.StateDeltaFromWire(s.hash, wire)
	if err != nil {
		return nil, err
	}
	return state.Checkpoint, nil
}

func (s *Indexed) witnesses(where string, args ...any) (result []cll.WitnessState, resultErr error) {
	rows, err := s.db.Query("SELECT witness FROM witnesses "+where+" ORDER BY checkpoint_size,witness_id", args...)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
	// Empty, not nil, as the full replay's state has it.
	result = []cll.WitnessState{}
	for rows.Next() {
		var encoded []byte
		if err := rows.Scan(&encoded); err != nil {
			return nil, err
		}
		witness, err := backend.UnmarshalWitness(s.hash, encoded)
		if err != nil {
			return nil, err
		}
		result = append(result, witness)
	}
	return result, rows.Err()
}

func (s *Indexed) loadState() (result cll.State, resultErr error) {
	wire, err := s.metadata()
	if err != nil {
		return cll.State{}, err
	}
	rows, err := s.db.Query("SELECT node FROM nodes ORDER BY position")
	if err != nil {
		return cll.State{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
	for rows.Next() {
		var node []byte
		if err := rows.Scan(&node); err != nil {
			return cll.State{}, err
		}
		wire.Nodes = append(wire.Nodes, base64.StdEncoding.EncodeToString(node))
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return cll.State{}, err
	}
	state, err := backend.StateFromWire(s.hash, wire)
	if err != nil {
		return cll.State{}, err
	}
	state.Witnesses, err = s.witnesses("")
	return state, err
}

// LoadCLL reads the whole state, so it does cost in proportion to the log.
func (s *Indexed) LoadCLL(ctx context.Context) (cll.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return cll.State{}, err
	}
	return s.loadState()
}

// engine holds the current state, without entries, for a commit's rules.
func (s *Indexed) engine() (*backend.Engine, error) {
	state, err := s.loadState()
	if err != nil {
		return nil, err
	}
	engine := backend.NewWithHash(s.hash)
	return engine, engine.Replace(nil, state)
}

// commit writes the event and then the index's state.
func (s *Indexed) commit(item event, state cll.State, first int, witnesses []cll.WitnessState) error {
	metadata, err := backend.MarshalMetadata(state)
	if err != nil {
		return err
	}
	line, err := s.journal(item)
	if err != nil {
		return err
	}
	err = s.update(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE meta SET state=?,journal_version=? WHERE id=1", metadata, item.Version); err != nil {
			return err
		}
		if err := writeState(tx, first, state.Nodes, witnesses); err != nil {
			return err
		}
		return cover(tx, s.end, line, s.count)
	}, len(line), s.count)
	if err != nil {
		return s.abandon(err)
	}
	s.log.version = item.Version
	return nil
}

func (s *Indexed) CommitCLL(ctx context.Context, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return err
	}
	engine, err := s.engine()
	if err != nil {
		return err
	}
	snapshot := engine.Snapshot()
	first := len(engine.SharedState().Nodes)
	if err := engine.CommitCLL(expectedSize, expectedCheckpoint, next); err != nil {
		return err
	}
	delta, err := engine.DeltaSince(snapshot)
	if err != nil {
		return err
	}
	wire, err := backend.StateToWire(delta)
	if err != nil {
		return err
	}
	var checkpoint *string
	if expectedCheckpoint != nil {
		encoded := base64.StdEncoding.EncodeToString(expectedCheckpoint)
		checkpoint = &encoded
	}
	var firstEntry []byte
	if err := s.db.QueryRow("SELECT value FROM entries WHERE seq=1").Scan(&firstEntry); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	version := commitVersion(s.log.version, engine.SharedState().Nodes, firstEntry)
	return s.commit(event{Version: version, Type: "cll.commit", ExpectedSize: fmt.Sprintf("%d", expectedSize), ExpectedCheckpoint: checkpoint, State: &wire}, engine.SharedState(), first, delta.Witnesses)
}

func (s *Indexed) pending(ctx context.Context, query func(*backend.Engine) ([]cll.WitnessState, error)) ([]cll.WitnessState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return nil, err
	}
	engine, err := s.engine()
	if err != nil {
		return nil, err
	}
	return query(engine)
}

func (s *Indexed) PendingWitnesses(ctx context.Context, now time.Time, limit int) ([]cll.WitnessState, error) {
	return s.pending(ctx, func(e *backend.Engine) ([]cll.WitnessState, error) { return e.PendingWitnesses(now, limit) })
}

func (s *Indexed) PendingWitnessesFor(ctx context.Context, witnessID string, now time.Time, limit int) ([]cll.WitnessState, error) {
	return s.pending(ctx, func(e *backend.Engine) ([]cll.WitnessState, error) {
		return e.PendingWitnessesFor(witnessID, now, limit)
	})
}

func (s *Indexed) GetWitness(ctx context.Context, witnessID string, checkpointSize uint64) (cll.WitnessState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return cll.WitnessState{}, err
	}
	engine, err := s.engine()
	if err != nil {
		return cll.WitnessState{}, err
	}
	return engine.GetWitness(witnessID, checkpointSize)
}

func (s *Indexed) CommitWitness(ctx context.Context, expectedAttempts uint32, next cll.WitnessState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(ctx); err != nil {
		return err
	}
	engine, err := s.engine()
	if err != nil {
		return err
	}
	if err := engine.CommitWitness(expectedAttempts, next); err != nil {
		return err
	}
	stamped := backend.StampWitness(next)
	wire, err := backend.WitnessToWire(stamped)
	if err != nil {
		return err
	}
	state := engine.SharedState()
	updated, err := engine.GetWitness(next.WitnessID, next.CheckpointSize)
	if err != nil {
		return err
	}
	expected := expectedAttempts
	return s.commit(event{Version: s.log.version, Type: "witness.commit", ExpectedAttempts: &expected, Witness: &wire}, state, len(state.Nodes), []cll.WitnessState{updated})
}

// Close unlocks and closes the journal and its index. It is idempotent.
func (s *Indexed) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.release()
}

func (s *Indexed) release() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return errors.Join(err, s.log.closeFile())
}

// DefaultsToMMR01 makes a runner give a new SHA-256 log the mmr-profile-01
// leaf when its writer names no format (checkpoint.RunnerConfig.LeafFormat).
func (*Indexed) DefaultsToMMR01() bool { return true }

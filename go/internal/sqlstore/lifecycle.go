// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/sqltx"
)

// Gate coordinates store operations, exclusive transactions, and Close.
type Gate struct {
	mu     sync.RWMutex
	closed bool
	inTx   bool
}

// RLock acquires the shared operation lock.
func (g *Gate) RLock() { g.mu.RLock() }

// RUnlock releases the shared operation lock.
func (g *Gate) RUnlock() { g.mu.RUnlock() }

// Usable reports why the store cannot run an operation; the lock is held.
func (g *Gate) Usable() error {
	if g.closed {
		return cll.ErrClosed
	}
	if g.inTx {
		return fmt.Errorf("%w: a transaction is open on this store", cll.ErrInvalid)
	}
	return nil
}

func (g *Gate) reserve() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.Usable(); err != nil {
		return err
	}
	g.inTx = true
	return nil
}

func (g *Gate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inTx = false
}

// Close is idempotent and waits for in-process operations on the handle.
func (g *Gate) Close(closeDB func() error, after func()) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	if g.inTx {
		return fmt.Errorf("%w: a transaction is open on this store", cll.ErrInvalid)
	}
	g.closed = true
	err := closeDB()
	if after != nil {
		after()
	}
	return err
}

// Base holds the shared lifecycle gate, handle, and dialect wiring for a SQL
// store. Backends keep Base unexported so no internal method leaks into their
// exported API.
type Base struct {
	Gate     Gate
	DB       *sql.DB
	Ref      LogRef
	Entry    *EntryDialect
	State    *StateDialect
	Classify func(error) error
	// RunRead wraps read operations in a dialect-specific transaction (SQLite);
	// nil reads directly against DB under Gate.RLock (MySQL, PostgreSQL).
	RunRead func(context.Context, func(Queryer) error) error
}

func (b *Base) classify(err error) error {
	if b.Classify != nil {
		return b.Classify(err)
	}
	return err
}

// WriteTx runs operation inside a sql.Tx guarded by Gate. When validate is
// non-nil, it runs before BeginTx.
func (b *Base) WriteTx(ctx context.Context, opts *sql.TxOptions, validate func() error, operation func(*sql.Tx) error) (err error) {
	b.Gate.RLock()
	defer b.Gate.RUnlock()
	if err := b.Gate.Usable(); err != nil {
		return err
	}
	if validate != nil {
		if err := validate(); err != nil {
			return err
		}
	}
	tx, err := b.DB.BeginTx(ctx, opts)
	if err != nil {
		return b.classify(err)
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	if err := operation(tx); err != nil {
		return b.classify(err)
	}
	if err := tx.Commit(); err != nil {
		return b.classify(err)
	}
	committed = true
	return nil
}

// BeginConn reserves the handle, starts a connection-bound transaction via
// start, and wires the shared sqltx.Dialect callbacks.
func (b *Base) BeginConn(
	ctx context.Context,
	rollback func(*sql.Conn) error,
	start func(context.Context) (*sql.Conn, func(context.Context) error, error),
) (cll.Transaction, error) {
	if err := b.Gate.reserve(); err != nil {
		return nil, err
	}
	conn, alive, err := start(ctx)
	if err != nil {
		b.Gate.release()
		return nil, err
	}
	return sqltx.New(sqltx.Dialect{
		Handle: conn,
		Alive:  alive,
		Append: func(ctx context.Context, input cll.AppendInput) (cll.AppendResult, error) {
			return b.Entry.Append(ctx, conn, b.Ref, input)
		},
		CommitCLL: func(ctx context.Context, size uint64, checkpoint []byte, next cll.State) error {
			return b.State.CommitState(ctx, conn, b.Ref, size, checkpoint, next)
		},
		Commit: func() error {
			if _, err := conn.ExecContext(context.Background(), "COMMIT"); err != nil {
				return errors.Join(err, rollback(conn))
			}
			return conn.Close()
		},
		Rollback: func() error { return rollback(conn) },
		Classify: b.Classify,
		Done:     b.Gate.release,
	}), nil
}

func doRead[T any](ctx context.Context, b *Base, op func(Queryer) (T, error)) (result T, err error) {
	if b.RunRead != nil {
		err = b.RunRead(ctx, func(q Queryer) error {
			result, err = op(q)
			return err
		})
		return result, err
	}
	b.Gate.RLock()
	defer b.Gate.RUnlock()
	if err := b.Gate.Usable(); err != nil {
		return result, err
	}
	result, err = op(b.DB)
	return result, b.classify(err)
}

// GetEntry loads the entry matching identity under the store's read path.
func (b *Base) GetEntry(ctx context.Context, identity []byte) (cll.Entry, error) {
	return doRead(ctx, b, func(q Queryer) (cll.Entry, error) {
		return b.Entry.GetEntry(ctx, q, b.Ref, identity)
	})
}

// ScanEntries reads up to limit entries after afterSeq under the store's read path.
func (b *Base) ScanEntries(ctx context.Context, afterSeq uint64, limit int) ([]cll.Entry, error) {
	return doRead(ctx, b, func(q Queryer) ([]cll.Entry, error) {
		return b.Entry.ScanEntries(ctx, q, b.Ref, afterSeq, limit)
	})
}

// EntryCount returns the highest stored sequence under the store's read path.
func (b *Base) EntryCount(ctx context.Context) (uint64, error) {
	return doRead(ctx, b, func(q Queryer) (uint64, error) {
		return b.Entry.EntryCount(ctx, q, b.Ref)
	})
}

// LoadCLL loads the CLL state under a consistent snapshot.
func (b *Base) LoadCLL(ctx context.Context) (result cll.State, err error) {
	if b.RunRead != nil {
		err = b.RunRead(ctx, func(q Queryer) error {
			result, err = b.State.LoadState(ctx, q, b.Ref, false)
			return err
		})
		return result, err
	}
	b.Gate.RLock()
	defer b.Gate.RUnlock()
	if err := b.Gate.Usable(); err != nil {
		return cll.State{}, err
	}
	tx, err := b.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return cll.State{}, b.classify(err)
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	result, err = b.State.LoadState(ctx, tx, b.Ref, false)
	if err != nil {
		return cll.State{}, b.classify(err)
	}
	if err = tx.Commit(); err != nil {
		return result, b.classify(err)
	}
	committed = true
	return result, nil
}

// PendingWitnesses returns up to limit due witnesses under the store's read path.
func (b *Base) PendingWitnesses(ctx context.Context, now time.Time, limit int) ([]cll.WitnessState, error) {
	return doRead(ctx, b, func(q Queryer) ([]cll.WitnessState, error) {
		return b.State.PendingWitnesses(ctx, q, b.Ref, now, limit)
	})
}

// PendingWitnessesFor returns up to limit due witnesses for witnessID.
func (b *Base) PendingWitnessesFor(ctx context.Context, witnessID string, now time.Time, limit int) ([]cll.WitnessState, error) {
	return doRead(ctx, b, func(q Queryer) ([]cll.WitnessState, error) {
		return b.State.PendingWitnessesFor(ctx, q, b.Ref, witnessID, now, limit)
	})
}

// GetWitness loads one witness row under the store's read path.
func (b *Base) GetWitness(ctx context.Context, witnessID string, checkpointSize uint64) (cll.WitnessState, error) {
	return doRead(ctx, b, func(q Queryer) (cll.WitnessState, error) {
		return b.State.GetWitness(ctx, q, b.Ref, witnessID, checkpointSize)
	})
}

// RollbackConn rolls back and returns conn to the pool. A connection whose
// rollback cannot be confirmed is discarded instead.
func RollbackConn(conn *sql.Conn) error {
	_, err := conn.ExecContext(context.Background(), "ROLLBACK")
	if err == nil {
		return conn.Close()
	}
	_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // closes it
	return err
}

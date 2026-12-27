// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"sync"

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
	err := closeDB()
	g.closed = true
	if after != nil {
		after()
	}
	return err
}

// Read runs a read-only operation against db under the shared lifecycle lock.
func (g *Gate) Read(db Queryer, classify func(error) error, operation func(Queryer) error) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if err := g.Usable(); err != nil {
		return err
	}
	return classify(operation(db))
}

// ReadState loads the CLL state inside a READ ONLY REPEATABLE READ transaction.
func (g *Gate) ReadState(ctx context.Context, db *sql.DB, classify func(error) error, load func(context.Context, Queryer) (cll.State, error), operation func(cll.State) error) (err error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if err := g.Usable(); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return classify(err)
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	state, err := load(ctx, tx)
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

// BeginConn reserves the handle, starts a connection-bound transaction via
// start, and wires the shared sqltx.Dialect callbacks.
func (g *Gate) BeginConn(
	ctx context.Context,
	ref LogRef,
	entries *EntryDialect,
	state *StateDialect,
	classify func(error) error,
	rollback func(*sql.Conn) error,
	start func(context.Context) (*sql.Conn, func(context.Context) error, error),
) (cll.Transaction, error) {
	if err := g.reserve(); err != nil {
		return nil, err
	}
	conn, alive, err := start(ctx)
	if err != nil {
		g.release()
		return nil, err
	}
	return sqltx.New(sqltx.Dialect{
		Handle: conn,
		Alive:  alive,
		Append: func(ctx context.Context, input cll.AppendInput) (cll.AppendResult, error) {
			return entries.Append(ctx, conn, ref, input)
		},
		CommitCLL: func(ctx context.Context, size uint64, checkpoint []byte, next cll.State) error {
			return state.CommitState(ctx, conn, ref, state.SelectMetaForUpdate != "", size, checkpoint, next)
		},
		Commit: func() error {
			if _, err := conn.ExecContext(context.Background(), "COMMIT"); err != nil {
				return errors.Join(err, rollback(conn))
			}
			return conn.Close()
		},
		Rollback: func() error { return rollback(conn) },
		Classify: classify,
		Done:     g.release,
	}), nil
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

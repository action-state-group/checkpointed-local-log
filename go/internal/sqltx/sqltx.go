// Package sqltx is the state machine of cll.Transaction that the SQL backends
// share; each supplies the statements of its dialect.
package sqltx

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
)

// Dialect is one begun transaction, already holding the log's write lock.
type Dialect struct {
	Handle cll.SQLHandle
	// Alive returns cll.ErrContention when the database ended the transaction.
	Alive     func(context.Context) error
	Append    func(context.Context, cll.AppendInput) (cll.AppendResult, error)
	CommitCLL func(context.Context, uint64, []byte, cll.State) error
	// Commit and Rollback end the transaction and free its connection, also
	// when they fail.
	Commit   func() error
	Rollback func() error
	Classify func(error) error
	// Done runs once, after the transaction ended.
	Done func()
}

type transaction struct {
	mu      sync.Mutex
	dialect Dialect
	ended   bool
	failed  bool
}

// New returns the cll.Transaction over dialect.
func New(dialect Dialect) cll.Transaction {
	return &transaction{dialect: dialect}
}

func (t *transaction) Handle() cll.SQLHandle { return t.dialect.Handle }

func (t *transaction) Append(ctx context.Context, input cll.AppendInput) (result cll.AppendResult, err error) {
	err = t.operate(ctx, func() error {
		result, err = t.dialect.Append(ctx, input)
		return err
	})
	if err != nil {
		return cll.AppendResult{}, err
	}
	return result, nil
}

func (t *transaction) CommitCLL(ctx context.Context, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	return t.operate(ctx, func() error {
		return t.dialect.CommitCLL(ctx, expectedSize, expectedCheckpoint, next)
	})
}

// operate runs one operation; anything but success leaves the transaction able
// only to roll back, a panic included.
func (t *transaction) operate(ctx context.Context, operation func() error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	t.failed = true
	if err := operation(); err != nil {
		return t.dialect.Classify(err)
	}
	t.failed = false
	return nil
}

// check returns why the transaction cannot go on. Writing on after the database
// ended it would commit each statement by itself.
func (t *transaction) check(ctx context.Context) error {
	if t.ended {
		return fmt.Errorf("%w: the transaction has ended", cll.ErrInvalid)
	}
	if t.failed {
		return fmt.Errorf("%w: an operation failed; the transaction can only roll back", cll.ErrInvalid)
	}
	if err := t.dialect.Alive(ctx); err != nil {
		t.failed = true
		return err
	}
	return nil
}

func (t *transaction) Commit() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(context.Background()); err != nil {
		if t.ended {
			return err
		}
		return errors.Join(err, t.end(t.dialect.Rollback))
	}
	return t.end(t.dialect.Commit)
}

func (t *transaction) Rollback() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return nil
	}
	return t.end(t.dialect.Rollback)
}

func (t *transaction) end(finish func() error) error {
	t.ended = true
	defer t.dialect.Done()
	return t.dialect.Classify(finish())
}

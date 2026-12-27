// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/portable"
)

// CloseRows joins rows.Close onto cause.
func CloseRows(rows *sql.Rows, cause error) error {
	return errors.Join(cause, rows.Close())
}

// RequireMetadata checks that query returns a metadata row for ref.ID.
func RequireMetadata(ctx context.Context, q Queryer, query string, ref LogRef) error {
	var found int
	err := q.QueryRowContext(ctx, query, ref.ID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: missing CLL metadata", cll.ErrCorrupt)
	}
	return err
}

// EntryFromRow validates and constructs an Entry from scanned row columns.
func EntryFromRow(ref LogRef, seq uint64, value []byte, timestamp string) (cll.Entry, error) {
	if seq == 0 || seq > cll.MaxPortableInteger || len(value) != ref.Hash.Width() {
		return cll.Entry{}, fmt.Errorf("%w: stored entry is invalid", cll.ErrCorrupt)
	}
	appendedAt, err := portable.ParseTime(timestamp)
	if err != nil {
		return cll.Entry{}, fmt.Errorf("%w: stored entry time is invalid", cll.ErrCorrupt)
	}
	return cll.Entry{Seq: seq, Value: append([]byte(nil), value...), AppendedAt: appendedAt}, nil
}

// LastSeq returns the highest stored sequence from a MAX(seq) query, or zero
// for an empty log.
func LastSeq(ctx context.Context, q Queryer, query string, ref LogRef) (uint64, error) {
	var maximum sql.NullInt64
	if err := q.QueryRowContext(ctx, query, ref.ID).Scan(&maximum); err != nil {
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

// ClassifyScanError wraps a database/sql scan type mismatch as cll.ErrCorrupt.
func ClassifyScanError(err error) error {
	if err != nil && strings.HasPrefix(err.Error(), "sql: Scan error") {
		return fmt.Errorf("%w: %v", cll.ErrCorrupt, err)
	}
	return err
}

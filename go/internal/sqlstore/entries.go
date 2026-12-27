// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/portable"
)

// RowScanner is implemented by *sql.Row and *sql.Rows.
type RowScanner interface {
	Scan(dest ...any) error
}

// EntryDialect supplies the SQL queries and optional dialect hooks for entry operations.
type EntryDialect struct {
	SelectByValue string
	InsertEntry   string
	SelectRange   string
	SelectMaxSeq  string
	// LastSeq returns the highest stored sequence; nil uses LastSeq with SelectMaxSeq.
	LastSeq func(context.Context, Queryer, LogRef) (uint64, error)
	// BeforeLookup runs before selecting an entry by value when non-nil (e.g. SQLite TEXT check).
	BeforeLookup func(context.Context, Queryer, LogRef, []byte) error
	// ScanEntry decodes (seq, value, appended_at) from a row; nil uses standard types.
	ScanEntry func(RowScanner) (uint64, []byte, string, error)
}

// EntryCount returns the highest stored sequence (or zero for an empty log).
func (d *EntryDialect) EntryCount(ctx context.Context, q Queryer, ref LogRef) (uint64, error) {
	if d.LastSeq != nil {
		return d.LastSeq(ctx, q, ref)
	}
	return LastSeq(ctx, q, ref.SQL(d.SelectMaxSeq), ref)
}

// Append validates input and appends inside the caller's write transaction.
func (d *EntryDialect) Append(ctx context.Context, tx Queryer, ref LogRef, input cll.AppendInput) (cll.AppendResult, error) {
	if err := ValidateAppend(ref, input); err != nil {
		return cll.AppendResult{}, err
	}
	return d.AppendEntry(ctx, tx, ref, input)
}

// ValidateAppend validates an AppendInput against ref's hash width and portable time range.
func ValidateAppend(ref LogRef, input cll.AppendInput) error {
	if len(input.Value) != ref.Hash.Width() || portable.ValidateTime(input.AppendedAt) != nil {
		return fmt.Errorf("%w: invalid append input", cll.ErrInvalid)
	}
	return nil
}

func (d *EntryDialect) scanEntry(row RowScanner) (uint64, []byte, string, error) {
	if d.ScanEntry != nil {
		return d.ScanEntry(row)
	}
	var seq uint64
	var value []byte
	var timestamp string
	err := row.Scan(&seq, &value, &timestamp)
	return seq, value, timestamp, err
}

// AppendEntry appends validated input inside the caller's write transaction.
func (d *EntryDialect) AppendEntry(ctx context.Context, tx Queryer, ref LogRef, input cll.AppendInput) (cll.AppendResult, error) {
	var none cll.AppendResult
	if d.BeforeLookup != nil {
		if err := d.BeforeLookup(ctx, tx, ref, input.Value); err != nil {
			return none, err
		}
	}
	seq, value, timestamp, err := d.scanEntry(tx.QueryRowContext(ctx, ref.SQL(d.SelectByValue), ref.ID, input.Value))
	if err == nil {
		entry, err := EntryFromRow(ref, seq, value, timestamp)
		if err != nil {
			return none, err
		}
		return cll.AppendResult{Entry: entry, Outcome: cll.AppendIdempotent}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return none, err
	}
	count, err := d.EntryCount(ctx, tx, ref)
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
	if _, err := tx.ExecContext(ctx, ref.SQL(d.InsertEntry), ref.ID, seq, input.Value, timestamp); err != nil {
		return none, err
	}
	return cll.AppendResult{Entry: cll.Entry{Seq: seq, Value: append([]byte(nil), input.Value...), AppendedAt: portable.NormalizeTime(input.AppendedAt)}, Outcome: cll.AppendInserted}, nil
}

// GetEntry loads the single entry matching identity.
func (d *EntryDialect) GetEntry(ctx context.Context, q Queryer, ref LogRef, identity []byte) (cll.Entry, error) {
	if len(identity) != ref.Hash.Width() {
		return cll.Entry{}, fmt.Errorf("%w: entry value has wrong width", cll.ErrInvalid)
	}
	if d.BeforeLookup != nil {
		if err := d.BeforeLookup(ctx, q, ref, identity); err != nil {
			return cll.Entry{}, err
		}
	}
	seq, value, timestamp, err := d.scanEntry(q.QueryRowContext(ctx, ref.SQL(d.SelectByValue), ref.ID, identity))
	if errors.Is(err, sql.ErrNoRows) {
		return cll.Entry{}, cll.ErrNotFound
	}
	if err != nil {
		return cll.Entry{}, err
	}
	return EntryFromRow(ref, seq, value, timestamp)
}

// ScanEntries reads up to limit entries after afterSeq in ascending sequence order.
func (d *EntryDialect) ScanEntries(ctx context.Context, q Queryer, ref LogRef, afterSeq uint64, limit int) (result []cll.Entry, scanErr error) {
	if afterSeq > cll.MaxPortableInteger || limit < 1 || limit > cll.MaxScanLimit {
		return nil, fmt.Errorf("%w: invalid entry scan", cll.ErrInvalid)
	}
	rows, err := q.QueryContext(ctx, ref.SQL(d.SelectRange), ref.ID, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	defer func() { scanErr = errors.Join(scanErr, rows.Close()) }()
	for rows.Next() {
		seq, value, timestamp, err := d.scanEntry(rows)
		if err != nil {
			return result, err
		}
		entry, err := EntryFromRow(ref, seq, value, timestamp)
		if err != nil {
			return result, err
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

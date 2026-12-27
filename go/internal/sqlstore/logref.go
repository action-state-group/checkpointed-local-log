// SPDX-License-Identifier: Apache-2.0

// Package sqlstore contains the persistence logic shared by the SQL backends.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
)

// Queryer is the subset of *sql.DB, *sql.Tx, and *sql.Conn used by the SQL backends.
type Queryer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// LogRef names a log and carries its hash, which selects the tables it lives
// in: a SHA-256 log uses cll_*, a SHA-384 log uses cll384_*.
type LogRef struct {
	ID   string
	Hash cll.Hash
}

var sha384Tables = strings.NewReplacer(
	"cll_meta", "cll384_meta",
	"cll_entries", "cll384_entries",
	"cll_nodes", "cll384_nodes",
	"cll_witnesses", "cll384_witnesses",
)

// SQL rewrites a statement over the cll_* tables to the log's own. A SHA-256
// log's statements are used as written, so its database is unchanged.
func (r LogRef) SQL(query string) string {
	if r.Hash.Normalize() == cll.HashSHA256 {
		return query
	}
	return sha384Tables.Replace(query)
}

// Statements rewrites each DDL statement in base for the log's hash.
func (r LogRef) Statements(base []string) []string {
	result := make([]string, len(base))
	for i, statement := range base {
		result[i] = r.SQL(statement)
	}
	return result
}

// ResolveLog decides which hash's tables hold the log. Creating (initialize)
// uses want, defaulting to SHA-256 when empty, and refuses an ID the other
// hash already uses. Opening with want reads only that hash's tables; without
// it the hash is the one found, and an ID found under both is refused.
func ResolveLog(ctx context.Context, q Queryer, logID string, want cll.Hash, initialize bool, hasLog func(context.Context, Queryer, LogRef) (bool, error)) (LogRef, error) {
	found := map[cll.Hash]bool{}
	for _, h := range []cll.Hash{cll.HashSHA256, cll.HashSHA384} {
		exists, err := hasLog(ctx, q, LogRef{ID: logID, Hash: h})
		if err != nil {
			return LogRef{}, err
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
			return LogRef{}, cll.UnsupportedHash(other(want), fmt.Sprintf("log %q is a %s log, not %s", logID, other(want), want))
		}
		return LogRef{ID: logID, Hash: want}, nil
	}
	switch {
	case found[cll.HashSHA256] && found[cll.HashSHA384]:
		return LogRef{}, cll.UnsupportedHash(cll.HashSHA384, fmt.Sprintf("log %q exists as both a sha256 and a sha384 log; open one with OpenWithHash", logID))
	case found[cll.HashSHA384]:
		return LogRef{ID: logID, Hash: cll.HashSHA384}, nil
	}
	return LogRef{ID: logID, Hash: cll.HashSHA256}, nil
}

// HasLogTable reports whether tableQuery finds ref's metadata table and
// rowQuery finds ref.ID in it, classifying errors via classify.
func HasLogTable(ctx context.Context, q Queryer, tableQuery, rowQuery string, ref LogRef, classify func(error) error) (bool, error) {
	var name string
	err := q.QueryRowContext(ctx, tableQuery, ref.SQL("cll_meta")).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, classify(err)
	}
	ok, err := HasLogRow(ctx, q, ref.SQL(rowQuery), ref.ID)
	return ok, classify(err)
}

// HasLogRow reports whether query finds a row for logID.
func HasLogRow(ctx context.Context, q Queryer, query, logID string) (bool, error) {
	var one int
	err := q.QueryRowContext(ctx, query, logID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

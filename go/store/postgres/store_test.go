package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/cll/conformance"
	"github.com/action-state-group/checkpointed-local-log/go/internal/sqltx/sqltxtest"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	containerpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// startPostgres returns the URL of a new, empty database server.
func startPostgres(t *testing.T) string {
	t.Helper()
	if os.Getenv("CI") == "" {
		testcontainers.SkipIfProviderIsNotHealthy(t)
	}
	container, err := containerpostgres.Run(t.Context(), "postgres:17",
		containerpostgres.WithDatabase("cll"),
		containerpostgres.WithUsername("cll"),
		containerpostgres.WithPassword("password"),
		containerpostgres.BasicWaitStrategies(),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		require.NoError(t, container.Terminate(ctx))
	})
	dsn, err := container.ConnectionString(t.Context(), "sslmode=disable")
	require.NoError(t, err)
	return dsn
}

func connect(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

// rebind numbers the ? placeholders of the shared SQL checks.
func rebind(query string) string {
	for n := 1; strings.Contains(query, "?"); n++ {
		query = strings.Replace(query, "?", "$"+strconv.Itoa(n), 1)
	}
	return query
}

func initOpen(t *testing.T, dsn, logID string) *Store {
	t.Helper()
	require.NoError(t, Init(t.Context(), dsn, logID))
	store, err := Open(t.Context(), dsn, logID)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	return store
}

func entry(n byte) cll.AppendInput {
	return cll.AppendInput{Value: bytes.Repeat([]byte{n}, cll.EntryBytes), AppendedAt: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)}
}

func TestContractAndCrossHandle(t *testing.T) {
	dsn := startPostgres(t)
	require.NoError(t, Init(t.Context(), dsn, "contract"))
	store, err := Open(t.Context(), dsn, "contract")
	require.NoError(t, err)
	storetest.Run(t, store)

	storetest.CrossHandle(t, initOpen(t, dsn, "shared"), initOpen(t, dsn, "shared"))

	// Every case gets its own log ID in the same database.
	logs, count := map[any]string{}, 0
	conformance.Run(t, conformance.Config{
		Open: func(t *testing.T) any {
			count++
			logID := fmt.Sprintf("conformance-%d", count)
			require.NoError(t, Init(t.Context(), dsn, logID))
			store, err := Open(t.Context(), dsn, logID)
			require.NoError(t, err)
			logs[store] = logID
			return store
		},
		Reopen: func(t *testing.T, current any) any {
			logID := logs[current]
			require.NoError(t, current.(*Store).Close())
			store, err := Open(t.Context(), dsn, logID)
			require.NoError(t, err)
			logs[store] = logID
			return store
		},
		SecondHandle: func(t *testing.T, current any) any {
			store, err := Open(t.Context(), dsn, logs[current])
			require.NoError(t, err)
			return store
		},
	})
}

func TestApplicationTableCoexistence(t *testing.T) {
	dsn := startPostgres(t)
	storetest.SQLApplicationTableCoexistence(t, connect(t, dsn), func(logID string) (cll.Backend, error) {
		if err := Init(t.Context(), dsn, logID); err != nil {
			return nil, err
		}
		return Open(t.Context(), dsn, logID)
	}, rebind)
}

func TestSchema(t *testing.T) {
	dsn := startPostgres(t)
	db := connect(t, dsn)
	tables := func() (count int) {
		require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM pg_tables WHERE tablename LIKE 'cll\\_%'").Scan(&count))
		return count
	}
	for _, open := range []func(context.Context, string, string) (*Store, error){Open, OpenUnvalidated} {
		_, err := open(t.Context(), dsn, "existing")
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.Zero(t, tables(), "open must not create tables")
	}

	// Concurrent first initializations take turns.
	var group sync.WaitGroup
	failures := make([]error, 8)
	for i := range failures {
		group.Add(1)
		go func() {
			defer group.Done()
			failures[i] = Init(t.Context(), dsn, fmt.Sprintf("log-%d", i%2))
		}()
	}
	group.Wait()
	require.NoError(t, errors.Join(failures...))
	require.Equal(t, 4, tables())

	_, err := db.Exec("ALTER TABLE cll_nodes SET UNLOGGED")
	require.NoError(t, err)
	require.ErrorIs(t, Init(t.Context(), dsn, "log-0"), cll.ErrCorrupt)
	_, err = Open(t.Context(), dsn, "log-0")
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = db.Exec("ALTER TABLE cll_nodes SET LOGGED")
	require.NoError(t, err)

	// A missing table is damage, not something to recreate empty.
	_, err = db.Exec("ALTER TABLE cll_witnesses RENAME TO set_aside")
	require.NoError(t, err)
	require.ErrorIs(t, Init(t.Context(), dsn, "log-0"), cll.ErrCorrupt)
	require.Equal(t, 3, tables())
	_, err = OpenUnvalidated(t.Context(), dsn, "log-0")
	require.ErrorIs(t, err, cll.ErrCorrupt)

	// Tables split across the search path would be locked by different rows.
	for _, statement := range []string{
		"ALTER TABLE set_aside RENAME TO cll_witnesses",
		"CREATE SCHEMA first",
		"CREATE TABLE first.cll_meta (LIKE cll_meta INCLUDING ALL)",
		"INSERT INTO first.cll_meta SELECT * FROM cll_meta",
	} {
		_, err = db.Exec(statement)
		require.NoError(t, err)
	}
	_, err = OpenUnvalidated(t.Context(), dsn+"&search_path=first,public", "log-0")
	require.ErrorIs(t, err, cll.ErrCorrupt)
	require.ErrorContains(t, err, "different schemas")
}

func TestBadInputAndRows(t *testing.T) {
	_, err := Open(t.Context(), "host=localhost password = synthetic-secret port=nope", "log")
	require.ErrorIs(t, err, cll.ErrInvalid)
	require.NotContains(t, err.Error(), "synthetic-secret")

	dsn := startPostgres(t)
	store := initOpen(t, dsn, "bad-rows")
	_, err = store.Append(t.Context(), entry(1))
	require.NoError(t, err)
	db := connect(t, dsn)
	_, err = db.Exec("INSERT INTO cll_witnesses VALUES('bad-rows','primary','1',0,'not json')")
	require.NoError(t, err)
	_, err = store.PendingWitnesses(t.Context(), time.Now(), 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.PendingWitnessesFor(t.Context(), "bad id", time.Now(), 1)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = db.Exec("UPDATE cll_entries SET seq=-1 WHERE log_id='bad-rows'")
	require.NoError(t, err)
	_, err = Open(t.Context(), dsn, "bad-rows")
	require.ErrorIs(t, err, cll.ErrCorrupt)
}

func TestSelectOnlyOpen(t *testing.T) {
	dsn := startPostgres(t)
	store := initOpen(t, dsn, "existing")
	_, err := store.Append(t.Context(), entry(1))
	require.NoError(t, err)
	db := connect(t, dsn)
	for _, statement := range []string{
		"CREATE ROLE reader LOGIN PASSWORD 'reader'",
		"GRANT SELECT ON ALL TABLES IN SCHEMA public TO reader",
	} {
		_, err := db.Exec(statement)
		require.NoError(t, err)
	}
	reader, err := Open(t.Context(), strings.Replace(dsn, "cll:password@", "reader:reader@", 1), "existing")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reader.Close()) })
	entries, err := reader.ScanEntries(t.Context(), 0, 10)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestClassify(t *testing.T) {
	for _, code := range []string{"40001", "40P01", "55P03"} {
		require.ErrorIs(t, classify(&pgconn.PgError{Code: code}), cll.ErrContention)
	}
	for _, table := range []string{
		"cll_entries", "cll_meta", "cll_nodes", "cll_witnesses",
		"cll384_entries", "cll384_meta", "cll384_nodes", "cll384_witnesses",
	} {
		require.ErrorIs(t, classify(&pgconn.PgError{Code: "23505", TableName: table}), cll.ErrContention, table)
	}
	for _, table := range []string{"", "caller_rows", "deferred384", "cll_orders", "cll384_orders", "cll384x_entries", "other_cll_entries"} {
		require.NotErrorIs(t, classify(&pgconn.PgError{Code: "23505", TableName: table}), cll.ErrContention, table)
	}
}

// waitBlocked waits until some backend is waiting for holder's locks.
func waitBlocked(t *testing.T, db *sql.DB, holder int) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting bool
		err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", holder).Scan(&waiting)
		return err == nil && waiting
	}, 10*time.Second, 20*time.Millisecond)
}

func backendPID(t *testing.T, handle cll.SQLHandle) (pid int) {
	t.Helper()
	require.NoError(t, handle.QueryRowContext(t.Context(), "SELECT pg_backend_pid()").Scan(&pid))
	return pid
}

func TestTransactions(t *testing.T) {
	dsn := startPostgres(t)
	require.NoError(t, Init(t.Context(), dsn, "default"))
	db := connect(t, dsn)
	sqltxtest.Run(t, sqltxtest.Fixture{
		Init:            func(logID string) error { return Init(t.Context(), dsn, logID) },
		Open:            func(logID string) (sqltxtest.Store, error) { return Open(t.Context(), dsn, logID) },
		OpenUnvalidated: func(logID string) (sqltxtest.Store, error) { return OpenUnvalidated(t.Context(), dsn, logID) },
		DB:              db,
		Rebind:          rebind,
	})

	// Two connections race to append: the second waits for the row lock, then
	// reads the sequence the first committed. The default isolation does not
	// matter.
	t.Run("a waiting writer reads the committed sequence", func(t *testing.T) {
		first := initOpen(t, dsn, "race")
		second := initOpen(t, dsn+"&default_transaction_isolation=serializable", "race")
		tx, err := first.Begin(t.Context())
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
		held, err := tx.Append(t.Context(), entry(1))
		require.NoError(t, err)
		require.Equal(t, uint64(1), held.Entry.Seq)
		type outcome struct {
			result cll.AppendResult
			err    error
		}
		done := make(chan outcome, 1)
		go func() {
			result, err := second.Append(t.Context(), entry(2))
			done <- outcome{result, err}
		}()
		waitBlocked(t, db, backendPID(t, tx.Handle()))
		require.NoError(t, tx.Commit())
		got := <-done
		require.NoError(t, got.err)
		require.Equal(t, uint64(2), got.result.Entry.Seq)
	})

	t.Run("commit_witness waits for the row lock too", func(t *testing.T) {
		store := initOpen(t, dsn, "witness-lock")
		other := initOpen(t, dsn, "witness-lock")
		tx, err := store.Begin(t.Context())
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
		done := make(chan error, 1)
		go func() {
			done <- other.CommitWitness(t.Context(), 0, cll.WitnessState{
				WitnessID: "primary", CheckpointSize: 1, Checkpoint: []byte("c"), NextAttemptAt: time.Now()})
		}()
		waitBlocked(t, db, backendPID(t, tx.Handle()))
		require.NoError(t, tx.Rollback())
		require.ErrorIs(t, <-done, cll.ErrContention) // no such row
	})

	t.Run("the lock wait is bounded", func(t *testing.T) {
		store := initOpen(t, dsn, "bounded")
		impatient := initOpen(t, dsn+"&lock_timeout=200ms", "bounded")
		tx, err := store.Begin(t.Context())
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
		_, err = impatient.Append(t.Context(), entry(1))
		require.ErrorIs(t, err, cll.ErrContention)
		_, err = impatient.Begin(t.Context())
		require.ErrorIs(t, err, cll.ErrContention)

		deadline, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		waiting := initOpen(t, dsn, "bounded")
		_, err = waiting.Begin(deadline)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NoError(t, tx.Rollback())
		_, err = waiting.Append(t.Context(), entry(1))
		require.NoError(t, err)

		// A session without a lock_timeout gets one for the transaction.
		held, err := store.Begin(t.Context())
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, held.Rollback()) })
		var timeout, isolation string
		require.NoError(t, held.Handle().QueryRowContext(t.Context(), "SHOW lock_timeout").Scan(&timeout))
		require.NoError(t, held.Handle().QueryRowContext(t.Context(), "SHOW transaction_isolation").Scan(&isolation))
		require.Equal(t, "50s", timeout)
		require.Equal(t, "read committed", isolation)
	})

	// PostgreSQL rolls a failed transaction back on COMMIT without an error.
	t.Run("a swallowed failed statement cannot commit", func(t *testing.T) {
		store := initOpen(t, dsn, "swallowed")
		tx, err := store.Begin(t.Context())
		require.NoError(t, err)
		_, err = tx.Append(t.Context(), entry(1))
		require.NoError(t, err)
		_, err = tx.Handle().ExecContext(t.Context(), "SELECT 1/0")
		require.Error(t, err)
		require.ErrorIs(t, tx.Commit(), cll.ErrContention)
		count, err := store.EntryCount(t.Context())
		require.NoError(t, err)
		require.Zero(t, count)
	})

	t.Run("an application constraint failing at commit keeps its error", func(t *testing.T) {
		_, err := db.Exec("CREATE TABLE deferred (n INTEGER, UNIQUE(n) DEFERRABLE INITIALLY DEFERRED)")
		require.NoError(t, err)
		store := initOpen(t, dsn, "deferred")
		tx, err := store.Begin(t.Context())
		require.NoError(t, err)
		_, err = tx.Handle().ExecContext(t.Context(), "INSERT INTO deferred VALUES(1),(1)")
		require.NoError(t, err)
		_, err = tx.Append(t.Context(), entry(1))
		require.NoError(t, err)
		err = tx.Commit()
		var pgErr *pgconn.PgError
		require.True(t, errors.As(err, &pgErr), "%v", err)
		require.NotErrorIs(t, err, cll.ErrContention)
		count, err := store.EntryCount(t.Context())
		require.NoError(t, err)
		require.Zero(t, count)
	})
}

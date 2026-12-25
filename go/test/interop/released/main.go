// Command released appends one entry to an existing log and runs the checkpoint
// runner over it, naming no leaf format, as a program built on a released
// version does. scripts/check-released-writers.sh builds it against releases.
//
// usage: released <jsonl|sqlite|mysql|postgres> <target> <log-id> [raw]
//
// "raw" opens a MySQL or PostgreSQL log without validating it and only
// appends, which a release before the leaf-format mark still does.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/jsonl"
	"github.com/action-state-group/checkpointed-local-log/go/store/mysql"
	"github.com/action-state-group/checkpointed-local-log/go/store/postgres"
	"github.com/action-state-group/checkpointed-local-log/go/store/sqlite"
)

func main() {
	if err := run(os.Args[1], os.Args[2], os.Args[3], len(os.Args) > 4); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(backend, target, logID string, raw bool) error {
	open := func() (cll.Backend, error) { return sqlite.Open(target, logID) }
	ctx := context.Background()
	switch backend {
	case "jsonl":
		open = func() (cll.Backend, error) { return jsonl.Open(target) }
	case "mysql":
		open = func() (cll.Backend, error) {
			if raw {
				return mysql.OpenUnvalidated(ctx, target, logID)
			}
			return mysql.Open(ctx, target, logID)
		}
	case "postgres":
		open = func() (cll.Backend, error) {
			if raw {
				return postgres.OpenUnvalidated(ctx, target, logID)
			}
			return postgres.Open(ctx, target, logID)
		}
	}
	store, err := open()
	if err != nil {
		return err
	}
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return err
	}
	now := time.Now().UTC()
	if _, err := store.Append(context.Background(), cll.AppendInput{Value: value, AppendedAt: now}); err != nil {
		return err
	}
	if raw {
		return store.Close()
	}
	// The interop drivers' key.
	signer, err := checkpoint.NewEd25519Signer(ed25519.NewKeyFromSeed([]byte("\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07")))
	if err != nil {
		return err
	}
	config := checkpoint.DefaultRunnerConfig(logID)
	config.Cadence = checkpoint.Config{CadenceEntries: 1, CadenceAge: time.Hour}
	runner, err := checkpoint.NewRunner(config, store, signer)
	if err != nil {
		return err
	}
	if _, err := runner.RunOnce(context.Background(), now); err != nil {
		return err
	}
	return store.Close()
}

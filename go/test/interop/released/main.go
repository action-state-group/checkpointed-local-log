// Command released appends one entry to an existing log and runs the checkpoint
// runner over it, naming no leaf format, as a program built on a released
// version does. scripts/check-released-writers.sh builds it against releases.
//
// usage: released <jsonl|sqlite> <target> <log-id>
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
	"github.com/action-state-group/checkpointed-local-log/go/store/sqlite"
)

func main() {
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(backend, target, logID string) error {
	open := func() (cll.Backend, error) { return sqlite.Open(target, logID) }
	if backend == "jsonl" {
		open = func() (cll.Backend, error) { return jsonl.Open(target) }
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

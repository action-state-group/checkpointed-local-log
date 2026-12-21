package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"strconv"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/jsonl"
	"github.com/action-state-group/checkpointed-local-log/go/store/mysql"
	"github.com/action-state-group/checkpointed-local-log/go/store/postgres"
	"github.com/action-state-group/checkpointed-local-log/go/store/sqlite"
)

// The SHA-384 modes: Go and Rust build an MMR_SHA384 log, and each reads the
// other's (Rust's storage_interop has the same two modes); the other libraries
// are only asked to refuse it (their expect-unsupported mode).
//
//	create-sha384 <backend> <target> <log-id> <entries> <checkpoint|none>
//	verify-sha384 <backend> <target> <log-id> <entries> <checkpoint|none>

func sha384Entry(n int) []byte {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], uint64(n))
	digest := sha512.Sum384(raw[:])
	return digest[:]
}

func initSHA384(ctx context.Context, backendName, target, logID string) error {
	switch backendName {
	case "mysql":
		return mysql.InitWithHash(ctx, target, logID, cll.HashSHA384)
	case "postgres":
		return postgres.InitWithHash(ctx, target, logID, cll.HashSHA384)
	case "sqlite":
		return sqlite.InitWithHash(target, logID, cll.HashSHA384)
	case "jsonl":
		return jsonl.InitWithHash(target, cll.HashSHA384)
	}
	return fmt.Errorf("unsupported backend %q", backendName)
}

func parseSHA384Args(args []string) (int, bool, error) {
	if len(args) != 6 {
		return 0, false, fmt.Errorf("usage: %s <backend> <target> <log-id> <entries> <checkpoint|none>", args[0])
	}
	count, err := strconv.Atoi(args[4])
	if err != nil || count < 0 {
		return 0, false, fmt.Errorf("invalid entry count %q", args[4])
	}
	return count, args[5] == "checkpoint", nil
}

func createSHA384(ctx context.Context, args []string) error {
	count, withCheckpoint, err := parseSHA384Args(args)
	if err != nil {
		return err
	}
	backendName, target, logID := args[1], args[2], args[3]
	if err := initSHA384(ctx, backendName, target, logID); err != nil {
		return err
	}
	store, err := openBackend(ctx, backendName, target, logID)
	if err != nil {
		return err
	}
	for n := 0; n < count; n++ {
		if _, err := store.Append(ctx, cll.AppendInput{Value: sha384Entry(n), AppendedAt: baseTime.Add(time.Duration(n) * time.Second)}); err != nil {
			return err
		}
	}
	if withCheckpoint {
		key, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return err
		}
		signer, err := checkpoint.NewMLDSASigner(key, checkpoint.ProfileCNSA2)
		if err != nil {
			return err
		}
		config := checkpoint.DefaultRunnerConfig(logID)
		config.Cadence.CadenceEntries = 1
		runner, err := checkpoint.NewRunner(config, store, signer)
		if err != nil {
			return err
		}
		if _, err := runner.RunOnce(ctx, baseTime.Add(time.Hour)); err != nil {
			return err
		}
	}
	return store.Close()
}

// verifySHA384 reopens the log, which reads its hash from the store, and
// checks it is the SHA-384 log create-sha384 wrote.
func verifySHA384(ctx context.Context, args []string) error {
	count, withCheckpoint, err := parseSHA384Args(args)
	if err != nil {
		return err
	}
	store, err := openBackend(ctx, args[1], args[2], args[3])
	if err != nil {
		return err
	}
	defer store.Close()
	state, err := store.LoadCLL(ctx)
	if err != nil {
		return err
	}
	if state.LogHash() != cll.HashSHA384 {
		return fmt.Errorf("log hash is %q, want sha384", state.LogHash())
	}
	entries, err := store.ScanEntries(ctx, 0, cll.MaxScanLimit)
	if err != nil {
		return err
	}
	if len(entries) != count {
		return fmt.Errorf("got %d entries, want %d", len(entries), count)
	}
	tree, err := mmr.NewWithHash(mmr.SHA384, nil)
	if err != nil {
		return err
	}
	for n, entry := range entries {
		if !bytes.Equal(entry.Value, sha384Entry(n)) {
			return fmt.Errorf("entry %d differs", n)
		}
		if _, err := tree.Append(entry.Value); err != nil {
			return err
		}
	}
	if withCheckpoint {
		if state.Checkpoint == nil || state.Checkpoint.Size != tree.Size() {
			return fmt.Errorf("checkpoint missing or not at size %d", tree.Size())
		}
		for _, peak := range state.Checkpoint.Peaks {
			if len(peak) != 48 {
				return fmt.Errorf("checkpoint peak is %d bytes", len(peak))
			}
		}
	} else if state.Checkpoint != nil {
		return fmt.Errorf("unexpected checkpoint")
	}
	if state.Size != tree.Size() && count > 0 && withCheckpoint {
		return fmt.Errorf("log size %d, want %d", state.Size, tree.Size())
	}
	return nil
}

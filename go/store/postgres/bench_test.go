// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/require"
	containerpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

var (
	benchTime = time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	benchSeq  atomic.Uint64
)

func benchEntryValue(seq uint64) []byte {
	v := make([]byte, cll.EntryBytes)
	binary.BigEndian.PutUint64(v[cll.EntryBytes-8:], seq)
	return v
}

func benchPostgresDSN(b *testing.B) string {
	b.Helper()
	if dsn := os.Getenv("CLL_POSTGRES_URL"); dsn != "" {
		return dsn
	}
	container, err := containerpostgres.Run(b.Context(), "postgres:17",
		containerpostgres.WithDatabase("cll"),
		containerpostgres.WithUsername("cll"),
		containerpostgres.WithPassword("password"),
		containerpostgres.BasicWaitStrategies(),
	)
	require.NoError(b, err)
	b.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		require.NoError(b, container.Terminate(ctx))
	})
	dsn, err := container.ConnectionString(b.Context(), "sslmode=disable")
	require.NoError(b, err)
	return dsn
}

func openBenchStore(b *testing.B, prefix string) *Store {
	b.Helper()
	dsn := benchPostgresDSN(b)
	logID := fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), benchSeq.Add(1))
	require.NoError(b, Init(b.Context(), dsn, logID))
	store, err := Open(b.Context(), dsn, logID)
	require.NoError(b, err)
	b.Cleanup(func() { require.NoError(b, store.Close()) })
	return store
}

func BenchmarkAppendOne(b *testing.B) {
	store := openBenchStore(b, "bench-append-one")
	ctx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 1; i <= b.N; i++ {
		_, err := store.Append(ctx, cll.AppendInput{Value: benchEntryValue(uint64(i)), AppendedAt: benchTime})
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAppendBatch(b *testing.B) {
	const batchSize = 25
	store := openBenchStore(b, "bench-append-batch")
	ctx := b.Context()
	var seq uint64
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		tx, err := store.Begin(ctx)
		if err != nil {
			b.Fatal(err)
		}
		for range batchSize {
			seq++
			if _, err := tx.Append(ctx, cll.AppendInput{Value: benchEntryValue(seq), AppendedAt: benchTime}); err != nil {
				_ = tx.Rollback()
				b.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadRange(b *testing.B) {
	store := openBenchStore(b, "bench-read-range")
	ctx := b.Context()
	tx, err := store.Begin(ctx)
	require.NoError(b, err)
	for i := uint64(1); i <= 200; i++ {
		_, err := tx.Append(ctx, cll.AppendInput{Value: benchEntryValue(i), AppendedAt: benchTime})
		require.NoError(b, err)
	}
	require.NoError(b, tx.Commit())

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		entries, err := store.ScanEntries(ctx, 50, 100)
		if err != nil {
			b.Fatal(err)
		}
		if len(entries) != 100 {
			b.Fatalf("got %d entries, want 100", len(entries))
		}
	}
}

func BenchmarkCheckpoint(b *testing.B) {
	store := openBenchStore(b, "bench-checkpoint")
	ctx := b.Context()
	_, err := store.Append(ctx, cll.AppendInput{Value: benchEntryValue(1), AppendedAt: benchTime})
	require.NoError(b, err)
	tree, err := mmr.NewWithLeafFormat(nil, mmr.LeafFormatMMR01)
	require.NoError(b, err)
	_, err = tree.Append(benchEntryValue(1))
	require.NoError(b, err)
	peaks, err := tree.PeakHashesAt(tree.Size())
	require.NoError(b, err)
	prevCP := []byte("checkpoint-0")
	prevSize := tree.Size()
	require.NoError(b, store.CommitCLL(ctx, 0, nil, cll.State{
		Size: prevSize, IndexedSeq: 1, Nodes: tree.Nodes(),
		Checkpoint: &cll.CheckpointState{Bytes: prevCP, Size: prevSize, IndexedSeq: 1, Peaks: peaks},
	}))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 2; i <= b.N+1; i++ {
		if _, err := tree.Append(benchEntryValue(uint64(i))); err != nil {
			b.Fatal(err)
		}
		nextPeaks, err := tree.PeakHashesAt(tree.Size())
		if err != nil {
			b.Fatal(err)
		}
		nextCP := []byte(fmt.Sprintf("checkpoint-%d", i))
		nextSize := tree.Size()
		if err := store.CommitCLL(ctx, prevSize, prevCP, cll.State{
			Size: nextSize, IndexedSeq: uint64(i), Nodes: tree.Nodes(),
			Checkpoint: &cll.CheckpointState{Bytes: nextCP, Size: nextSize, IndexedSeq: uint64(i), Peaks: nextPeaks},
		}); err != nil {
			b.Fatal(err)
		}
		prevSize = nextSize
		prevCP = nextCP
	}
}

package backend

import (
	"bytes"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

func TestRelationalEncodersOmitRowsAndRoundTripWitness(t *testing.T) {
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	witness := cll.WitnessState{
		WitnessID:      "witness.example",
		CheckpointSize: 1,
		Checkpoint:     []byte("checkpoint"),
		NextAttemptAt:  now,
	}
	metadata, err := MarshalMetadata(cll.State{
		Nodes:     [][]byte{bytes.Repeat([]byte{1}, cll.EntryBytes)},
		Witnesses: []cll.WitnessState{witness},
	})
	require.NoError(t, err)
	require.Contains(t, string(metadata), `"nodes":[]`)
	require.Contains(t, string(metadata), `"witnesses":[]`)

	encoded, err := MarshalWitness(witness)
	require.NoError(t, err)
	decoded, err := UnmarshalWitness(cll.HashSHA256, encoded)
	require.NoError(t, err)
	require.Equal(t, witness, decoded)
}

func TestStoredMarksRefuseNullAndEmptyTime(t *testing.T) {
	base := `{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":0,"nextAttemptAt":"2026-09-01T12:00:00.000Z","permanent":false,"marks":`
	for name, marks := range map[string]string{
		"marks null":     `null`,
		"tip null":       `{"version":1,"tip":null}`,
		"names null":     `{"version":1,"names":null}`,
		"empty timedOut": `{"version":1,"timedOutAt":""}`,
		"reason null":    `{"version":1,"reason":null}`,
		"version null":   `{"version":null}`,
	} {
		_, err := UnmarshalWitness(cll.HashSHA256, []byte(base+marks+`}`))
		require.ErrorIs(t, err, cll.ErrCorrupt, name)
	}
	row, err := UnmarshalWitness(cll.HashSHA256, []byte(base+`{"version":1,"future":null}}`))
	require.NoError(t, err)
	require.Equal(t, uint32(1), row.Marks.Version)
	row, err = UnmarshalWitness(cll.HashSHA256, []byte(base+`{"reason":"late"}}`))
	require.NoError(t, err)
	require.Equal(t, uint32(0), row.Marks.Version)
}

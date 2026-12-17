package backend

import (
	"bytes"
	"encoding/json"
	"os"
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

// TestStoredWitnessRowsFromSharedVectors runs the shared witnessRows vectors:
// an optional member null is corrupt, absent or present decodes.
func TestStoredWitnessRowsFromSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../cll/conformance/vectors.json")
	require.NoError(t, err)
	var doc struct {
		WitnessRows []struct {
			Name   string          `json:"name"`
			Row    json.RawMessage `json:"row"`
			Expect string          `json:"expect"`
		} `json:"witnessRows"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Len(t, doc.WitnessRows, 21)
	for _, c := range doc.WitnessRows {
		t.Run(c.Name, func(t *testing.T) {
			_, err := UnmarshalWitness(cll.HashSHA256, c.Row)
			switch c.Expect {
			case "ok":
				require.NoError(t, err)
			case "corrupt":
				require.ErrorIs(t, err, cll.ErrCorrupt)
			default:
				t.Fatalf("unknown expectation %q", c.Expect)
			}
		})
	}
}

// encoding/json reads "Marks" and "LASTERROR" as the same members as "marks"
// and "lastError", so a null spelled that way is refused too.
func TestStoredWitnessNullMemberMatchesNamesCaseInsensitively(t *testing.T) {
	base := `{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":0,"nextAttemptAt":"2026-09-01T12:00:00.000Z","permanent":false,`
	for _, member := range []string{`"Marks":null`, `"LASTERROR":null`, `"Receipt":null`} {
		_, err := UnmarshalWitness(cll.HashSHA256, []byte(base+`"marks":{"version":1},`+member+`}`))
		require.ErrorIs(t, err, cll.ErrCorrupt, member)
	}
}

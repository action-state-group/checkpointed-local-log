// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// legacyCheckpoint signs the checkpoint at size over prevSize with the legacy
// writer. prevSize 0 is a first checkpoint, prevSize == size a heartbeat.
func (f wire04Fixture) legacyCheckpoint(t *testing.T, prevSize, size uint64, cadence uint64) []byte {
	t.Helper()
	peaks, err := f.tree.PeakHashesAt(size)
	require.NoError(t, err)
	prevRoot := ""
	var prevPeaks [][]byte
	if prevSize > 0 {
		prevPeaks, err = f.tree.PeakHashesAt(prevSize)
		require.NoError(t, err)
		prevRoot = f.payload(t, prevSize, 0, "").Root
	}
	body, err := f.payload(t, size, prevSize, prevRoot).CanonicalJSON()
	require.NoError(t, err)
	var proof *mmr.ConsistencyProof
	if prevSize > 0 && prevSize < size {
		grown, err := f.tree.ConsistencyProof(prevSize, size)
		require.NoError(t, err)
		proof = &grown
	}
	var statement []byte
	if cadence != 0 {
		statement, err = f.signer.SignCheckpointLegacyWithCadence(t.Context(), body, peaks, prevPeaks, proof, cadence)
	} else {
		statement, err = f.signer.SignCheckpointLegacy(t.Context(), body, peaks, prevPeaks, proof)
	}
	require.NoError(t, err)
	return statement
}

// The legacy writer's bytes are the test-only sign01 oracle's, signing with
// the same deterministic Ed25519 key, so the claims, headers and order agree.
func TestSignCheckpointLegacyMatchesThe01Oracle(t *testing.T) {
	for _, grown := range []struct {
		name  string
		extra int
	}{{"old peaks under one new peak", 1}, {"right peaks", 3}} {
		t.Run(grown.name, func(t *testing.T) {
			f := newWire04Fixture(t)
			prevSize := f.tree.Size()
			prevRoot := f.payload(t, prevSize, 0, "").Root
			f.grow(t, grown.extra)
			size := f.tree.Size()
			require.Equal(t, f.sign01(t, prevSize, 0, ""), f.legacyCheckpoint(t, 0, prevSize, 0))
			require.Equal(t, f.sign01(t, size, prevSize, prevRoot), f.legacyCheckpoint(t, prevSize, size, 0))
			// Verified by this library's reader as one -01 statement.
			record, err := ParseRecord(f.legacyCheckpoint(t, prevSize, size, 0))
			require.NoError(t, err)
			require.NoError(t, record.VerifyEarlierFormSignature())
		})
	}
}

// Two leaves grown to three leave the old peak unchanged: its path is nil, and
// must be written as an empty array.
func TestSignCheckpointLegacyWritesAZeroStepPathAsAnEmptyArray(t *testing.T) {
	f := newWire04Fixture(t)
	statement := f.legacyCheckpoint(t, 3, 4, 0)
	record, err := ParseRecord(statement)
	require.NoError(t, err)
	require.NoError(t, record.VerifyEarlierFormSignature())
	require.Empty(t, record.ConsistencyProof.Witness[0])
	var claims map[string]cbor.RawMessage
	require.NoError(t, cbor.Unmarshal(mustSign1Payload(t, statement), &claims))
	var proof struct {
		Witness [][][]byte `cbor:"witness"`
	}
	require.NoError(t, cbor.Unmarshal(claims["consistency_proof"], &proof))
	require.NotNil(t, proof.Witness[0])
	require.Empty(t, proof.Witness[0])
}

// A legacy checkpoint is the -01 form: an array commitment (a first checkpoint
// has an empty previous one), no leaf_count, the cadence kept; a heartbeat
// repeats its commitment. The default stays -04.
func TestSignCheckpointLegacyForm(t *testing.T) {
	f := newWire04Fixture(t)
	size := f.tree.Size()
	for name, statement := range map[string][]byte{
		"first":     f.legacyCheckpoint(t, 0, size, 900),
		"heartbeat": f.legacyCheckpoint(t, size, size, 900),
	} {
		t.Run(name, func(t *testing.T) {
			var claims map[string]cbor.RawMessage
			require.NoError(t, cbor.Unmarshal(mustSign1Payload(t, statement), &claims))
			require.NotContains(t, claims, "leaf_count")
			var peaks [][]byte
			require.NoError(t, cbor.Unmarshal(claimBytes(t, claims, "commitment"), &peaks), "commitment holds a CBOR array")
			record, err := ParseRecord(statement)
			require.NoError(t, err)
			require.NoError(t, record.VerifyEarlierFormSignature())
			require.NotNil(t, record.Cadence)
			require.Equal(t, uint64(900), *record.Cadence)
			if name == "first" {
				require.Equal(t, []byte{}, claimBytes(t, claims, "prev_commitment"))
			} else {
				require.Equal(t, claims["commitment"], claims["prev_commitment"])
			}
		})
	}
	// The default is the -04 concatenation: not a CBOR array of peaks.
	f.grow(t, 3)
	first, _ := f.sign04(t, size, f.tree.Size())
	var claims map[string]cbor.RawMessage
	require.NoError(t, cbor.Unmarshal(mustSign1Payload(t, first), &claims))
	var peaks [][]byte
	require.Error(t, cbor.Unmarshal(claimBytes(t, claims, "commitment"), &peaks))
}

func claimBytes(t *testing.T, claims map[string]cbor.RawMessage, name string) []byte {
	t.Helper()
	var out []byte
	require.NoError(t, cbor.Unmarshal(claims[name], &out))
	return out
}

// The legacy writer keeps the writer's checks: no proof on a first or
// unchanged checkpoint, a proof on growth, equal peaks on a heartbeat.
func TestSignCheckpointLegacyKeepsTheChecks(t *testing.T) {
	f := newWire04Fixture(t)
	size := f.tree.Size()
	peaks, err := f.tree.PeakHashesAt(size)
	require.NoError(t, err)
	f.grow(t, 3)
	grownPeaks, err := f.tree.PeakHashesAt(f.tree.Size())
	require.NoError(t, err)
	proof, err := f.tree.ConsistencyProof(size, f.tree.Size())
	require.NoError(t, err)
	root := f.payload(t, size, 0, "").Root

	first, err := f.payload(t, size, 0, "").CanonicalJSON()
	require.NoError(t, err)
	_, err = f.signer.SignCheckpointLegacy(t.Context(), first, peaks, nil, &proof)
	require.Error(t, err, "a first checkpoint carries no proof")

	grown, err := f.payload(t, f.tree.Size(), size, root).CanonicalJSON()
	require.NoError(t, err)
	_, err = f.signer.SignCheckpointLegacy(t.Context(), grown, grownPeaks, peaks, nil)
	require.Error(t, err, "growth needs its proof")

	idle, err := f.payload(t, size, size, root).CanonicalJSON()
	require.NoError(t, err)
	_, err = f.signer.SignCheckpointLegacy(t.Context(), idle, peaks, grownPeaks[:1], nil)
	require.Error(t, err, "a heartbeat repeats its previous peaks")
	_, err = f.signer.SignCheckpointLegacy(t.Context(), idle, peaks, peaks, &proof)
	require.Error(t, err, "a heartbeat carries no proof")
	_, err = f.signer.SignCheckpointLegacy(t.Context(), first, [][]byte{{1}}, nil, nil)
	require.Error(t, err, "a peak of the wrong width")
}

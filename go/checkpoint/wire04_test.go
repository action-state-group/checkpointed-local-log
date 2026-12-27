package checkpoint

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"math/bits"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// wire04Fixture is a log of 7 entries (size 11) grown to 9 (size 16): the
// second checkpoint's consistency proof has 3 old peaks under 1 new peak and
// no right peaks; growing 7 to 10 entries (size 18) gives right peaks.
type wire04Fixture struct {
	private ed25519.PrivateKey
	signer  *Ed25519Signer
	tree    *mmr.Tree
}

func newWire04Fixture(t *testing.T) wire04Fixture {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := NewEd25519Signer(private)
	require.NoError(t, err)
	return wire04Fixture{private: private, signer: signer, tree: heartbeatTree(t)}
}

func (f wire04Fixture) grow(t *testing.T, leaves int) {
	t.Helper()
	for i := 0; i < leaves; i++ {
		_, err := f.tree.AppendHexIdentity(hex.EncodeToString(bytesOf(byte(100+i), 32)))
		require.NoError(t, err)
	}
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func (f wire04Fixture) payload(t *testing.T, size, prevSize uint64, prevRoot string) Payload {
	t.Helper()
	peaks, err := f.tree.PeakHashesAt(size)
	require.NoError(t, err)
	p := Payload{LogID: "wire04-log", KeyID: f.signer.KeyID(), MMRSize: size, Root: hex.EncodeToString(mmr.RootFromPeaks(peaks)), Timestamp: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	if prevSize > 0 {
		p.PrevSize, p.PrevRoot = prevSize, prevRoot
	}
	return p
}

// sign04 makes the first and the chained checkpoint in the -04 form.
func (f wire04Fixture) sign04(t *testing.T, prevSize, size uint64) (first, second []byte) {
	t.Helper()
	prevPeaks, err := f.tree.PeakHashesAt(prevSize)
	require.NoError(t, err)
	prev := f.payload(t, prevSize, 0, "")
	body, err := prev.CanonicalJSON()
	require.NoError(t, err)
	first, err = f.signer.SignCheckpoint(t.Context(), body, prevPeaks, nil, nil)
	require.NoError(t, err)
	peaks, err := f.tree.PeakHashesAt(size)
	require.NoError(t, err)
	proof, err := f.tree.ConsistencyProof(prevSize, size)
	require.NoError(t, err)
	next := f.payload(t, size, prevSize, prev.Root)
	body, err = next.CanonicalJSON()
	require.NoError(t, err)
	second, err = f.signer.SignCheckpoint(t.Context(), body, peaks, prevPeaks, &proof)
	require.NoError(t, err)
	return first, second
}

// sign01 is the test-only -01 writer: the commitment is a CBOR array of peaks
// and the consistency proof a map.
func (f wire04Fixture) sign01(t *testing.T, size, prevSize uint64, prevRoot string) []byte {
	t.Helper()
	peaks, err := f.tree.PeakHashesAt(size)
	require.NoError(t, err)
	commitment, err := mmr.CommitmentObject(peaks)
	require.NoError(t, err)
	claims := wireClaims01{Kind: wireKind, LogSize: size, Commitment: commitment, PrevCommitment: []byte{}, IssuedAt: "2026-12-16T12:00:00Z", PrevSize: prevSize}
	if prevSize > 0 {
		prevPeaks, err := f.tree.PeakHashesAt(prevSize)
		require.NoError(t, err)
		claims.PrevCommitment, err = mmr.CommitmentObject(prevPeaks)
		require.NoError(t, err)
		proof, err := f.tree.ConsistencyProof(prevSize, size)
		require.NoError(t, err)
		claims.ConsistencyProof = &wireConsistencyProof{SizeA: prevSize, SizeB: size, OldPeaks: proof.OldPeaks, Witness: proof.Witness, NewPeaks: proof.NewPeaks}
	}
	return signClaims(t, f.private, "wire04-log", claims)
}

func TestWire04RoundTripsThroughParseRecord(t *testing.T) {
	for _, grown := range []struct {
		name  string
		extra int
	}{{"old peaks under one new peak", 1}, {"right peaks", 3}} {
		t.Run(grown.name, func(t *testing.T) {
			f := newWire04Fixture(t)
			f.grow(t, 0)
			prevSize := f.tree.Size()
			f.grow(t, grown.extra)
			first, second := f.sign04(t, prevSize, f.tree.Size())
			for _, statement := range [][]byte{first, second} {
				record, err := ParseRecord(statement)
				require.NoError(t, err)
				require.NoError(t, record.VerifySignature())
				require.NoError(t, f.signer.VerifyCheckpoint(mustPayload(t, record), statement))
				require.Equal(t, VerifiedOutcome(t, statement), OutcomeVerified)
			}
			record, err := ParseRecord(second)
			require.NoError(t, err)
			require.NotNil(t, record.ConsistencyProof)
			require.True(t, mmr.VerifyConsistency(mmr.RootFromPeaks(record.PrevPeaks), mmr.RootFromPeaks(record.NewPeaks), *record.ConsistencyProof))
			want, err := f.tree.ConsistencyProof(prevSize, f.tree.Size())
			require.NoError(t, err)
			require.Equal(t, want.Witness, record.ConsistencyProof.Witness)
		})
	}
}

// VerifiedOutcome is the statement's outcome under no trusted list.
func VerifiedOutcome(t *testing.T, statement []byte) Outcome {
	t.Helper()
	return StatementOutcome(statement, nil)
}

func TestWire01StatementsStillParseAndVerify(t *testing.T) {
	f := newWire04Fixture(t)
	prevSize := f.tree.Size()
	prev := f.payload(t, prevSize, 0, "")
	f.grow(t, 3)
	for _, statement := range [][]byte{f.sign01(t, prevSize, 0, ""), f.sign01(t, f.tree.Size(), prevSize, prev.Root)} {
		record, err := ParseRecord(statement)
		require.NoError(t, err)
		require.ErrorIs(t, record.VerifySignature(), ErrEarlierForm)
		require.NoError(t, record.VerifyEarlierFormSignature())
		require.Equal(t, OutcomeEarlierForm, StatementOutcome(statement, nil))
	}
	// The two forms describe the same checkpoint.
	first, second := f.sign04(t, prevSize, f.tree.Size())
	_ = first
	old, err := ParseRecord(f.sign01(t, f.tree.Size(), prevSize, prev.Root))
	require.NoError(t, err)
	now, err := ParseRecord(second)
	require.NoError(t, err)
	require.Equal(t, old.Root, now.Root)
	require.Equal(t, old.PrevRoot, now.PrevRoot)
	require.Equal(t, old.NewPeaks, now.NewPeaks)
	require.Equal(t, old.ConsistencyProof.Witness, now.ConsistencyProof.Witness)
}

func (f wire04Fixture) claims04(t *testing.T, mutate func(*emitClaims)) []byte {
	t.Helper()
	prevSize := uint64(11)
	f.grow(t, 3)
	size := f.tree.Size()
	peaks, err := f.tree.PeakHashesAt(size)
	require.NoError(t, err)
	prevPeaks, err := f.tree.PeakHashesAt(prevSize)
	require.NoError(t, err)
	proof, err := f.tree.ConsistencyProof(prevSize, size)
	require.NoError(t, err)
	covered := wire02Covered(prevSize, size)
	encoded, err := canonicalCBOR.Marshal([]any{prevSize, size, proof.Witness, proof.NewPeaks[covered:]})
	require.NoError(t, err)
	claims := emitClaims{Kind: wireKind, LogSize: size, Commitment: joinPeaks(peaks), PrevSize: prevSize, PrevCommitment: joinPeaks(prevPeaks), IssuedAt: "2026-12-16T12:00:00Z", ConsistencyProof: encoded}
	mutate(&claims)
	payload, err := canonicalCBOR.Marshal(claims)
	require.NoError(t, err)
	return payload
}

func joinPeaks(peaks [][]byte) []byte {
	var out []byte
	for _, p := range peaks {
		out = append(out, p...)
	}
	return out
}

func TestWire04Refusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*emitClaims)
		want   string
	}{
		{"valid", func(*emitClaims) {}, ""},
		{"commitment is not whole nodes", func(c *emitClaims) { c.Commitment = c.Commitment[:len(c.Commitment)-1] }, "commitment-length"},
		{"commitment has a node too many", func(c *emitClaims) { c.Commitment = append(c.Commitment, make([]byte, 32)...) }, "commitment-length"},
		{"previous commitment has a node too few", func(c *emitClaims) { c.PrevCommitment = c.PrevCommitment[:len(c.PrevCommitment)-32] }, "commitment-length"},
		{"proof is not a byte string payload", func(c *emitClaims) { c.ConsistencyProof = []byte{0x01} }, "consistency_proof"},
		{"proof sizes disagree", func(c *emitClaims) {
			c.ConsistencyProof, _ = canonicalCBOR.Marshal([]any{uint64(3), c.LogSize, [][][]byte{}, [][]byte{}})
		}, "sizes"},
		{"right peaks are wrong", func(c *emitClaims) {
			c.ConsistencyProof, _ = canonicalCBOR.Marshal([]any{c.PrevSize, c.LogSize, [][][]byte{}, [][]byte{make([]byte, 32)}})
		}, "right-peaks"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newWire04Fixture(t)
			payload := f.claims04(t, tc.mutate)
			statement := signRaw(t, f.private, "wire04-log", payload)
			_, err := ParseRecord(statement)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
			require.Equal(t, OutcomeMalformed, StatementOutcome(statement, nil))
		})
	}
}

// A leaf_count claim must equal the leaves of log_size, and a SHA-256 reader
// refuses SHA-384 widths.
func TestWire04LeafCount(t *testing.T) {
	f := newWire04Fixture(t)
	_, err := ParseRecord(signRaw(t, f.private, "wire04-log", f.claims04(t, func(*emitClaims) {})))
	require.NoError(t, err)
	f = newWire04Fixture(t)
	payload := f.claims04(t, func(*emitClaims) {})
	var m map[string]cbor.RawMessage
	require.NoError(t, cbor.Unmarshal(payload, &m))
	m["leaf_count"], _ = canonicalCBOR.Marshal(uint64(99))
	bad, err := canonicalCBOR.Marshal(m)
	require.NoError(t, err)
	_, err = ParseRecord(signRaw(t, f.private, "wire04-log", bad))
	require.ErrorContains(t, err, "leaf_count")
	m["leaf_count"], _ = canonicalCBOR.Marshal(uint64(10))
	good, err := canonicalCBOR.Marshal(m)
	require.NoError(t, err)
	_, err = ParseRecord(signRaw(t, f.private, "wire04-log", good))
	require.NoError(t, err)
}

// A log written in -01 is reopened by the runner, extended and continued in
// -04: the -01 checkpoint verifies as the stored one and the next is linked to it.
func TestRunnerContinuesA01LogIn04(t *testing.T) {
	store, signer, started := catchUpFixture(t, 3)
	config := DefaultRunnerConfig("generic-log")
	config.Cadence.CadenceEntries = 1
	runner, err := NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started)
	require.NoError(t, err)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.NotNil(t, state.Checkpoint)
	parsed, err := ParseRecord(state.Checkpoint.Bytes)
	require.NoError(t, err)

	// Rewrite the stored checkpoint in the -01 form.
	commitment, err := mmr.CommitmentObject(state.Checkpoint.Peaks)
	require.NoError(t, err)
	claims := wireClaims01{Kind: wireKind, LogSize: parsed.MMRSize, Commitment: commitment, PrevCommitment: []byte{}, IssuedAt: "2026-09-03T12:01:00Z"}
	old := signClaimsWithSigner(t, signer, "generic-log", claims)
	// A fresh store with the same entries, holding the -01 checkpoint.
	fresh := memory.New()
	t.Cleanup(func() { require.NoError(t, fresh.Close()) })
	entries, err := store.ScanEntries(t.Context(), 0, 10)
	require.NoError(t, err)
	for _, entry := range entries {
		_, err = fresh.Append(t.Context(), cll.AppendInput{Value: entry.Value, AppendedAt: entry.AppendedAt})
		require.NoError(t, err)
	}
	next := state
	next.Checkpoint = &cll.CheckpointState{Bytes: old, Size: state.Checkpoint.Size, IndexedSeq: state.Checkpoint.IndexedSeq, Peaks: state.Checkpoint.Peaks}
	next.Witnesses = nil
	require.NoError(t, fresh.CommitCLL(t.Context(), 0, nil, next))
	store = fresh

	for i := 1; i <= 2; i++ {
		_, err = store.Append(t.Context(), cll.AppendInput{Value: bytesOf(byte(50+i), cll.EntryBytes), AppendedAt: started.Add(time.Duration(i) * time.Second)})
		require.NoError(t, err)
	}
	runner, err = NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started.Add(time.Minute))
	require.NoError(t, err)
	after, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint64(5), after.IndexedSeq)
	record, err := ParseRecord(after.Checkpoint.Bytes)
	require.NoError(t, err)
	oldRecord, err := ParseRecord(old)
	require.NoError(t, err)
	require.Equal(t, oldRecord.MMRSize, record.PrevSize)
	require.Equal(t, oldRecord.Root, record.PrevRoot)
	require.NotNil(t, record.ConsistencyProof)
	// The new one is -04: its commitment is the peaks concatenated.
	_, _, _, _, err = readClaims04(mmr.SHA256, mustSign1Payload(t, after.Checkpoint.Bytes), true)
	require.NoError(t, err)
	require.NoError(t, record.VerifySignature())
}

func signClaimsWithSigner(t *testing.T, signer *Ed25519Signer, logID string, claims wireClaims01) []byte {
	t.Helper()
	return signClaims(t, signer.private, logID, claims)
}

func mustSign1Payload(t *testing.T, statement []byte) []byte {
	t.Helper()
	var message cose.Sign1Message
	require.NoError(t, unmarshalSign1(statement, &message))
	return message.Payload
}

// Two leaves grown to three leave the old peak unchanged, so its consistency
// path has no steps. A proof that holds that path as a nil slice (as
// VerifyConsistencyWith accepts) is written as an empty array, never as CBOR
// null, which the reader refuses.
func TestWire04ZeroStepConsistencyPath(t *testing.T) {
	f := newWire04Fixture(t)
	oldPeaks, err := f.tree.PeakHashesAt(3)
	require.NoError(t, err)
	newPeaks, err := f.tree.PeakHashesAt(4)
	require.NoError(t, err)
	proof, err := f.tree.ConsistencyProof(3, 4)
	require.NoError(t, err)
	require.Len(t, proof.Witness, 1)
	proof.Witness[0] = nil
	prev := f.payload(t, 3, 0, "")
	next := f.payload(t, 4, 3, prev.Root)
	body, err := next.CanonicalJSON()
	require.NoError(t, err)
	statement, err := f.signer.SignCheckpoint(t.Context(), body, newPeaks, oldPeaks, &proof)
	require.NoError(t, err)
	record, err := ParseRecord(statement)
	require.NoError(t, err)
	require.NoError(t, record.VerifySignature())
	require.Len(t, record.ConsistencyProof.Witness, 1)
	require.NotNil(t, record.ConsistencyProof.Witness[0])
	require.Empty(t, record.ConsistencyProof.Witness[0])
}

// A canonical CBOR array of 31 peaks is 1056 bytes, which is also 33 peaks
// concatenated. At log_size 2^34 - 35 (33 peaks) the -04 reading is the right
// one, and the first form that parses must not win.
func TestWire04CommitmentThatIsAlsoAValid01Array(t *testing.T) {
	const size = 17179869149 // leaf count 2^33 - 1: 33 peaks
	leaves, ok := mmr.LeafCount(size)
	require.True(t, ok)
	require.Equal(t, 33, bits.OnesCount64(leaves))
	thirtyOne := make([][]byte, 31)
	for i := range thirtyOne {
		thirtyOne[i] = bytesOf(byte(i+1), 32)
	}
	array, err := mmr.CommitmentObjectWith(mmr.SHA256, thirtyOne)
	require.NoError(t, err)
	require.Len(t, array, 33*32)
	peaks := make([][]byte, 33)
	for i := range peaks {
		peaks[i] = array[i*32 : (i+1)*32]
	}
	f := newWire04Fixture(t)
	payload := Payload{
		LogID: "wire04-log", KeyID: f.signer.KeyID(), MMRSize: size,
		Root: hex.EncodeToString(mmr.RootFromPeaks(peaks)), Timestamp: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
	}
	body, err := payload.CanonicalJSON()
	require.NoError(t, err)
	statement, err := f.signer.SignCheckpoint(t.Context(), body, peaks, nil, nil)
	require.NoError(t, err)
	record, err := ParseRecord(statement)
	require.NoError(t, err)
	require.Len(t, record.NewPeaks, 33)
	require.NoError(t, record.VerifySignature())

	claims := mustSign1Payload(t, statement)
	require.True(t, isForm04(mmr.SHA256, claims))
	// A genuine -01 statement of the same log is read as -01.
	legacy := f.sign01(t, 11, 0, "")
	require.False(t, isForm04(mmr.SHA256, mustSign1Payload(t, legacy)))
}

// A -01 statement is held to the same leaf_count rule as -04.
func TestWire01LeafCountIsChecked(t *testing.T) {
	f := newWire04Fixture(t)
	f.grow(t, 4)
	size := uint64(7)
	leaves, ok := mmr.LeafCount(size)
	require.True(t, ok)
	peaks, err := f.tree.PeakHashesAt(size)
	require.NoError(t, err)
	commitment, err := mmr.CommitmentObject(peaks)
	require.NoError(t, err)
	for _, tc := range []struct {
		count uint64
		ok    bool
	}{{leaves, true}, {leaves + 1, false}, {0, false}} {
		count := tc.count
		claims := wireClaims01{Kind: wireKind, LogSize: size, Commitment: commitment, PrevCommitment: []byte{}, IssuedAt: "2026-12-16T12:00:00Z", LeafCount: &count}
		_, err := ParseRecord(signClaims(t, f.private, "wire04-log", claims))
		if tc.ok {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, "leaf_count")
		}
	}
}

func TestTheNamedReadTakesTheEarlierFormAlone(t *testing.T) {
	f := newWire04Fixture(t)
	_, current := f.sign04(t, 1, f.tree.Size())
	record, err := ParseRecord(current)
	require.NoError(t, err)
	require.NoError(t, record.VerifySignature())
	require.Error(t, record.VerifyEarlierFormSignature())
}

// The signer's public VerifyCheckpoint is a default verifier.
func TestVerifyCheckpointDoesNotPassTheEarlierForm(t *testing.T) {
	f := newWire04Fixture(t)
	size := f.tree.Size()
	body, err := f.payload(t, size, 0, "").CanonicalJSON()
	require.NoError(t, err)
	require.ErrorIs(t, f.signer.VerifyCheckpoint(body, f.sign01(t, size, 0, "")), ErrEarlierForm)
}

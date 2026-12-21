package backend

import (
	"bytes"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

// A SHA-384 engine keeps its hash across a commit and its delta, and refuses
// a commit that names the other hash.
func TestSHA384EngineDeltaKeepsTheHash(t *testing.T) {
	engine := NewWithHash(cll.HashSHA384)
	before := engine.Snapshot()
	value := bytes.Repeat([]byte{3}, 48)
	_, err := engine.Append(cll.AppendInput{Value: value, AppendedAt: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)})
	require.NoError(t, err)
	next := engine.State()
	next.Size, next.IndexedSeq, next.Nodes = 1, 1, [][]byte{value}
	require.NoError(t, engine.CommitCLL(0, nil, next))
	delta, err := engine.DeltaSince(before)
	require.NoError(t, err)
	require.Equal(t, cll.HashSHA384, delta.LogHash())

	replay := NewWithHash(cll.HashSHA384)
	require.NoError(t, replay.CommitCLLDelta(0, nil, delta))

	wrong := delta
	wrong.Hash = ""
	require.ErrorIs(t, NewWithHash(cll.HashSHA384).CommitCLLDelta(0, nil, wrong), cll.ErrInvalid)
}

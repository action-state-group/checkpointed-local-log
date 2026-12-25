package backend

import (
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

// A guarded state has no "size" member, which every earlier release requires,
// and reads back as the same state.
func TestGuardedMetadataHidesTheSizeFromEarlierReleases(t *testing.T) {
	state := cll.State{Size: 3, IndexedSeq: 2}
	guarded, err := MarshalGuardedMetadata(state)
	require.NoError(t, err)
	require.Equal(t, `{"leafSize":"3","indexedSeq":"2","nodes":[],"witnesses":[],"leaf":"mmr-profile-01"}`, string(guarded))
	wire, err := UnmarshalMetadata(guarded)
	require.NoError(t, err)
	require.Equal(t, "3", wire.Size)

	plain, err := MarshalMetadata(state)
	require.NoError(t, err)
	wire, err = UnmarshalMetadata(plain)
	require.NoError(t, err)
	require.Equal(t, "3", wire.Size)
}

func TestOnlyTheExactLeafSizeMemberIsRead(t *testing.T) {
	for range 50 {
		wire, err := UnmarshalMetadata([]byte(`{"leafSize":"1","LeafSize":null,"leaf":"mmr-profile-01"}`))
		require.NoError(t, err)
		require.Equal(t, "1", wire.Size)
	}
}

func TestAnAmbiguousStoredSizeIsCorrupt(t *testing.T) {
	for _, raw := range []string{
		`{"leafSize":"3","size":"3","leaf":"mmr-profile-01"}`,
		`{"leafSize":"3"}`,
		`{"leafSize":"3","size":"","leaf":"mmr-profile-01"}`,
		`{"leafSize":"3","size":null,"leaf":"mmr-profile-01"}`,
		`{"leafSize":null,"size":"3"}`,
		`{"leafSize":3,"leaf":"mmr-profile-01"}`,
		`{"leafSize":"3","leaf":"cll-02"}`,
		`{`,
	} {
		_, err := UnmarshalMetadata([]byte(raw))
		require.ErrorIs(t, err, cll.ErrCorrupt, raw)
	}
}

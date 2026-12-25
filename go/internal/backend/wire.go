package backend

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/portable"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

type WireEntry struct {
	Seq        string `json:"seq"`
	Value      string `json:"value"`
	AppendedAt string `json:"appendedAt"`
}

type WireWitness struct {
	WitnessID       string     `json:"witnessId"`
	CheckpointSize  string     `json:"checkpointSize"`
	Checkpoint      string     `json:"checkpoint"`
	Attempts        uint32     `json:"attempts"`
	NextAttemptAt   string     `json:"nextAttemptAt"`
	Receipt         *string    `json:"receipt,omitempty"`
	EntryHash       string     `json:"entryHash,omitempty"`
	EntryHashScheme string     `json:"entryHashScheme,omitempty"`
	LeafIndex       *int64     `json:"leafIndex,omitempty"`
	TreeSize        *int64     `json:"treeSize,omitempty"`
	Permanent       bool       `json:"permanent"`
	LastError       string     `json:"lastError,omitempty"`
	Marks           *WireMarks `json:"marks,omitempty"`
}

// WireMarks is the stored form of cll.WitnessMarks. Optional members are
// omitted when empty; a row written before marks existed has no marks member.
type WireMarks struct {
	Version    uint32   `json:"version"`
	Names      []string `json:"names,omitempty"`
	HTTPStatus uint16   `json:"httpStatus,omitempty"`
	Tip        *WireTip `json:"tip,omitempty"`
	TimedOutAt string   `json:"timedOutAt,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

// optionalWitnessMembers are the witness members that may be absent. A stored
// row never carries one as null: an optional value is absent, never null
// (docs/backend-contract.md, Optional values). Go decodes a null into a plain
// string or number as a silent no-op, so the check reads the raw members.
var optionalWitnessMembers = []string{"receipt", "entryHash", "entryHashScheme", "leafIndex", "treeSize", "lastError", "marks"}

// UnmarshalJSON refuses a null optional member as corrupt.
func (w *WireWitness) UnmarshalJSON(data []byte) error {
	type plain WireWitness
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	// encoding/json matches member names case-insensitively, so a "Marks" or
	// "LASTERROR" member reaches the same field; compare the same way.
	for key, raw := range members {
		if string(bytes.TrimSpace(raw)) != "null" {
			continue
		}
		for _, name := range optionalWitnessMembers {
			if strings.EqualFold(key, name) {
				return fmt.Errorf("%w: stored witness member %q is null", cll.ErrCorrupt, key)
			}
		}
	}
	return json.Unmarshal(data, (*plain)(w))
}

// UnmarshalJSON refuses a null member and an empty timedOutAt, which the other
// bindings refuse too.
func (m *WireMarks) UnmarshalJSON(data []byte) error {
	type plain WireMarks
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	for name, raw := range members {
		switch name {
		case "version", "names", "httpStatus", "tip", "timedOutAt", "reason":
		default:
			continue // an unknown member is ignored, as in every binding
		}
		if string(bytes.TrimSpace(raw)) == "null" {
			return fmt.Errorf("%w: stored witness marks member %q is null", cll.ErrCorrupt, name)
		}
	}
	if raw, ok := members["timedOutAt"]; ok && string(raw) == `""` {
		return fmt.Errorf("%w: stored witness marks timedOutAt is empty", cll.ErrCorrupt)
	}
	return json.Unmarshal(data, (*plain)(m))
}

// WireTip is the stored form of cll.WitnessTip.
type WireTip struct {
	Size string `json:"size"`
	Root string `json:"root"`
}

func marksToWire(m cll.WitnessMarks) (*WireMarks, error) {
	if m.Version == 0 && len(m.Names) == 0 && m.HTTPStatus == 0 && m.Tip == nil && m.TimedOutAt == nil && m.Reason == "" {
		return nil, nil
	}
	wire := &WireMarks{Version: m.Version, Names: append([]string(nil), m.Names...), HTTPStatus: m.HTTPStatus, Reason: m.Reason}
	if len(wire.Names) == 0 {
		wire.Names = nil
	}
	if m.Tip != nil {
		wire.Tip = &WireTip{Size: strconv.FormatUint(m.Tip.Size, 10), Root: m.Tip.Root}
	}
	if m.TimedOutAt != nil {
		at, err := portable.FormatTime(*m.TimedOutAt)
		if err != nil {
			return nil, err
		}
		wire.TimedOutAt = at
	}
	return wire, nil
}

// MarksFromWire decodes the stored form of marks; it does not validate them.
func MarksFromWire(wire *WireMarks) (cll.WitnessMarks, error) {
	if wire == nil {
		return cll.WitnessMarks{}, nil
	}
	m := cll.WitnessMarks{Version: wire.Version, Names: append([]string(nil), wire.Names...), HTTPStatus: wire.HTTPStatus, Reason: wire.Reason}
	if len(m.Names) == 0 {
		m.Names = nil
	}
	if wire.Tip != nil {
		size, err := parseDecimal(wire.Tip.Size)
		if err != nil || size > cll.MaxPortableInteger {
			return cll.WitnessMarks{}, fmt.Errorf("%w: stored witness tip size is invalid", cll.ErrCorrupt)
		}
		m.Tip = &cll.WitnessTip{Size: size, Root: wire.Tip.Root}
	}
	if wire.TimedOutAt != "" {
		at, err := portable.ParseTime(wire.TimedOutAt)
		if err != nil {
			return cll.WitnessMarks{}, fmt.Errorf("%w: stored witness timed-out time is invalid", cll.ErrCorrupt)
		}
		m.TimedOutAt = &at
	}
	return m, nil
}

type WireState struct {
	Size                 string        `json:"size"`
	IndexedSeq           string        `json:"indexedSeq"`
	Nodes                []string      `json:"nodes"`
	FirstPendingAt       *string       `json:"firstPendingAt,omitempty"`
	Checkpoint           *string       `json:"checkpoint,omitempty"`
	CheckpointSize       *string       `json:"checkpointSize,omitempty"`
	CheckpointIndexedSeq *string       `json:"checkpointIndexedSeq,omitempty"`
	CheckpointPeaks      *[]string     `json:"checkpointPeaks,omitempty"`
	Witnesses            []WireWitness `json:"witnesses"`
}

func EntryToWire(entry cll.Entry) (WireEntry, error) {
	timestamp, err := portable.FormatTime(entry.AppendedAt)
	if err != nil {
		return WireEntry{}, err
	}
	return WireEntry{Seq: strconv.FormatUint(entry.Seq, 10), Value: base64.StdEncoding.EncodeToString(entry.Value), AppendedAt: timestamp}, nil
}

// EntryFromWire decodes an entry of a log of the hash h, so its value must be
// h.Width() bytes.
func EntryFromWire(h cll.Hash, wire WireEntry) (cll.Entry, error) {
	seq, err := parseDecimal(wire.Seq)
	if err != nil || seq == 0 || seq > cll.MaxPortableInteger {
		return cll.Entry{}, fmt.Errorf("%w: stored entry sequence is invalid", cll.ErrCorrupt)
	}
	value, err := base64.StdEncoding.Strict().DecodeString(wire.Value)
	if err != nil || len(value) != h.Width() {
		return cll.Entry{}, fmt.Errorf("%w: stored entry value is invalid (a %s log takes %d-byte entries)", cll.ErrCorrupt, h.Normalize(), h.Width())
	}
	appendedAt, err := portable.ParseTime(wire.AppendedAt)
	if err != nil {
		return cll.Entry{}, fmt.Errorf("%w: stored entry time is invalid", cll.ErrCorrupt)
	}
	return cll.Entry{Seq: seq, Value: value, AppendedAt: appendedAt}, nil
}

func WitnessToWire(value cll.WitnessState) (WireWitness, error) {
	timestamp, err := portable.FormatTime(value.NextAttemptAt)
	if err != nil {
		return WireWitness{}, err
	}
	wire := WireWitness{
		WitnessID: value.WitnessID, CheckpointSize: strconv.FormatUint(value.CheckpointSize, 10),
		Checkpoint: base64.StdEncoding.EncodeToString(value.Checkpoint), Attempts: value.Attempts,
		NextAttemptAt: timestamp, Permanent: value.Permanent, LastError: value.LastError,
	}
	marks, err := marksToWire(value.Marks)
	if err != nil {
		return WireWitness{}, err
	}
	wire.Marks = marks
	if value.Receipt != nil {
		receipt := base64.StdEncoding.EncodeToString(value.Receipt.Bytes)
		wire.Receipt = &receipt
		wire.EntryHash = value.Receipt.EntryHash
		wire.EntryHashScheme = value.Receipt.EntryHashScheme
		wire.LeafIndex = value.Receipt.LeafIndex
		wire.TreeSize = value.Receipt.TreeSize
	}
	return wire, nil
}

func WitnessFromWire(h cll.Hash, wire WireWitness) (cll.WitnessState, error) {
	size, err := parseDecimal(wire.CheckpointSize)
	if err != nil {
		return cll.WitnessState{}, fmt.Errorf("%w: stored witness size is invalid", cll.ErrCorrupt)
	}
	checkpoint, err := base64.StdEncoding.Strict().DecodeString(wire.Checkpoint)
	if err != nil {
		return cll.WitnessState{}, fmt.Errorf("%w: stored witness checkpoint is invalid", cll.ErrCorrupt)
	}
	next, err := portable.ParseTime(wire.NextAttemptAt)
	if err != nil {
		return cll.WitnessState{}, fmt.Errorf("%w: stored witness time is invalid", cll.ErrCorrupt)
	}
	value := cll.WitnessState{WitnessID: wire.WitnessID, CheckpointSize: size, Checkpoint: checkpoint, Attempts: wire.Attempts, NextAttemptAt: next, Permanent: wire.Permanent, LastError: wire.LastError}
	marks, err := MarksFromWire(wire.Marks)
	if err != nil {
		return cll.WitnessState{}, err
	}
	value.Marks = marks
	if wire.Receipt != nil {
		receipt, decodeErr := base64.StdEncoding.Strict().DecodeString(*wire.Receipt)
		if decodeErr != nil {
			return cll.WitnessState{}, fmt.Errorf("%w: stored witness receipt is invalid", cll.ErrCorrupt)
		}
		value.Receipt = &cll.WitnessReceiptState{Bytes: receipt, EntryHash: wire.EntryHash, EntryHashScheme: wire.EntryHashScheme, LeafIndex: wire.LeafIndex, TreeSize: wire.TreeSize}
	} else if wire.EntryHash != "" || wire.EntryHashScheme != "" || wire.LeafIndex != nil || wire.TreeSize != nil {
		return cll.WitnessState{}, fmt.Errorf("%w: stored witness receipt metadata is incomplete", cll.ErrCorrupt)
	}
	if err := validateWitness(value, h, cll.ErrCorrupt); err != nil {
		return cll.WitnessState{}, err
	}
	return value, nil
}

func StateToWire(value cll.State) (WireState, error) {
	wire := WireState{Size: strconv.FormatUint(value.Size, 10), IndexedSeq: strconv.FormatUint(value.IndexedSeq, 10), Nodes: make([]string, len(value.Nodes)), Witnesses: make([]WireWitness, len(value.Witnesses))}
	for index, node := range value.Nodes {
		wire.Nodes[index] = base64.StdEncoding.EncodeToString(node)
	}
	if value.FirstPendingAt != nil {
		encoded, err := portable.FormatTime(*value.FirstPendingAt)
		if err != nil {
			return WireState{}, err
		}
		wire.FirstPendingAt = &encoded
	}
	if value.Checkpoint != nil {
		checkpoint := base64.StdEncoding.EncodeToString(value.Checkpoint.Bytes)
		size := strconv.FormatUint(value.Checkpoint.Size, 10)
		indexed := strconv.FormatUint(value.Checkpoint.IndexedSeq, 10)
		wire.Checkpoint, wire.CheckpointSize, wire.CheckpointIndexedSeq = &checkpoint, &size, &indexed
		peaks := make([]string, len(value.Checkpoint.Peaks))
		for index, peak := range value.Checkpoint.Peaks {
			peaks[index] = base64.StdEncoding.EncodeToString(peak)
		}
		wire.CheckpointPeaks = &peaks
	}
	for index, witness := range value.Witnesses {
		encoded, err := WitnessToWire(witness)
		if err != nil {
			return WireState{}, err
		}
		wire.Witnesses[index] = encoded
	}
	return wire, nil
}

// StateFromWire decodes the state of a log of the hash h. The wire form does
// not carry the hash: it is the log's, read from its store.
func StateFromWire(h cll.Hash, wire WireState) (cll.State, error) {
	value, err := stateFromWire(h, wire)
	if err != nil {
		return cll.State{}, err
	}
	if err := validateState(value, cll.ErrCorrupt); err != nil {
		return cll.State{}, err
	}
	return value, nil
}

// StateDeltaFromWire decodes one cll.commit event. Engine validates the final
// counters against its current state before appending these delta rows.
func StateDeltaFromWire(h cll.Hash, wire WireState) (cll.State, error) {
	return stateFromWire(h, wire)
}

func stateFromWire(h cll.Hash, wire WireState) (cll.State, error) {
	size, err := parseDecimal(wire.Size)
	if err != nil {
		return cll.State{}, fmt.Errorf("%w: stored CLL size is invalid", cll.ErrCorrupt)
	}
	indexed, err := parseDecimal(wire.IndexedSeq)
	if err != nil {
		return cll.State{}, fmt.Errorf("%w: stored indexed sequence is invalid", cll.ErrCorrupt)
	}
	value := cll.State{Hash: h.Canonical(), Size: size, IndexedSeq: indexed, Nodes: make([][]byte, 0, len(wire.Nodes)), Witnesses: make([]cll.WitnessState, len(wire.Witnesses))}
	for _, encoded := range wire.Nodes {
		node, decodeErr := base64.StdEncoding.Strict().DecodeString(encoded)
		if decodeErr != nil {
			return cll.State{}, fmt.Errorf("%w: stored node is invalid", cll.ErrCorrupt)
		}
		value.Nodes = append(value.Nodes, node)
	}
	if wire.FirstPendingAt != nil {
		timestamp, parseErr := portable.ParseTime(*wire.FirstPendingAt)
		if parseErr != nil {
			return cll.State{}, fmt.Errorf("%w: stored pending time is invalid", cll.ErrCorrupt)
		}
		value.FirstPendingAt = &timestamp
	}
	present := 0
	for _, exists := range []bool{wire.Checkpoint != nil, wire.CheckpointSize != nil, wire.CheckpointIndexedSeq != nil, wire.CheckpointPeaks != nil} {
		if exists {
			present++
		}
	}
	if present != 0 && present != 4 {
		return cll.State{}, fmt.Errorf("%w: stored checkpoint tuple is incomplete", cll.ErrCorrupt)
	}
	if present == 4 {
		checkpoint, decodeErr := base64.StdEncoding.Strict().DecodeString(*wire.Checkpoint)
		if decodeErr != nil {
			return cll.State{}, fmt.Errorf("%w: stored checkpoint is invalid", cll.ErrCorrupt)
		}
		checkpointSize, sizeErr := parseDecimal(*wire.CheckpointSize)
		checkpointIndexed, indexedErr := parseDecimal(*wire.CheckpointIndexedSeq)
		if sizeErr != nil || indexedErr != nil {
			return cll.State{}, fmt.Errorf("%w: stored checkpoint position is invalid", cll.ErrCorrupt)
		}
		peaks := make([][]byte, len(*wire.CheckpointPeaks))
		for index, encoded := range *wire.CheckpointPeaks {
			peak, peakErr := base64.StdEncoding.Strict().DecodeString(encoded)
			if peakErr != nil {
				return cll.State{}, fmt.Errorf("%w: stored checkpoint peak is invalid", cll.ErrCorrupt)
			}
			peaks[index] = peak
		}
		value.Checkpoint = &cll.CheckpointState{Bytes: checkpoint, Size: checkpointSize, IndexedSeq: checkpointIndexed, Peaks: peaks}
	}
	for index, encoded := range wire.Witnesses {
		witness, witnessErr := WitnessFromWire(h, encoded)
		if witnessErr != nil {
			return cll.State{}, witnessErr
		}
		value.Witnesses[index] = witness
	}
	return value, nil
}

// MarshalMetadata encodes the relational metadata projection. Nodes and
// witnesses live in authoritative indexed tables and are omitted here.
func MarshalMetadata(value cll.State) ([]byte, error) {
	return marshalMetadata(value, "")
}

// MarshalMetadataWithLeaf is MarshalMetadata that names the leaf format of a
// log in the newer one ("leaf", the last member). A release that does not know
// the format rewrites the state without it, which the store's trigger refuses.
func MarshalMetadataWithLeaf(value cll.State, format mmr.LeafFormat) ([]byte, error) {
	return marshalMetadata(value, format)
}

func marshalMetadata(value cll.State, format mmr.LeafFormat) ([]byte, error) {
	value.Nodes = [][]byte{}
	value.Witnesses = []cll.WitnessState{}
	wire, err := StateToWire(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		WireState
		Leaf mmr.LeafFormat `json:"leaf,omitempty"`
	}{wire, format})
}

// MarshalGuardedMetadata is the stored state of a MySQL or PostgreSQL log in
// the mmr-profile-01 leaf format. Its size is the member "leafSize", not
// "size", which every release before this one requires: such a release cannot
// load the state, so it writes no leaf and no checkpoint.
func MarshalGuardedMetadata(value cll.State) ([]byte, error) {
	encoded, err := MarshalMetadataWithLeaf(value, mmr.LeafFormatMMR01)
	if err != nil {
		return nil, err
	}
	// Size is the first member of WireState.
	return bytes.Replace(encoded, []byte(`{"size":`), []byte(`{"leafSize":`), 1), nil
}

// UnmarshalMetadata decodes the stored state of a MySQL or PostgreSQL log, in
// either form.
func UnmarshalMetadata(raw []byte) (WireState, error) {
	var stored struct {
		WireState
		Leaf mmr.LeafFormat `json:"leaf"`
	}
	var members map[string]json.RawMessage
	err := json.Unmarshal(raw, &stored)
	if err == nil {
		err = json.Unmarshal(raw, &members)
	}
	if err != nil {
		return WireState{}, fmt.Errorf("%w: decode CLL metadata: %v", cll.ErrCorrupt, err)
	}
	// encoding/json matches member names case-insensitively; compare the same way.
	var leafSize json.RawMessage
	var size bool
	for name, value := range members {
		switch {
		case strings.EqualFold(name, "leafSize"):
			leafSize = value
		case strings.EqualFold(name, "size"):
			size = true
		}
	}
	if leafSize != nil {
		var decoded *string
		if size || stored.Leaf != mmr.LeafFormatMMR01 || json.Unmarshal(leafSize, &decoded) != nil || decoded == nil {
			return WireState{}, fmt.Errorf("%w: stored CLL size is ambiguous", cll.ErrCorrupt)
		}
		stored.Size = *decoded
	}
	return stored.WireState, nil
}

// InNewerLeafFormat reports whether a SHA-256 log with these nodes and this
// first entry is in the mmr-profile-01 leaf format. Releases before it append
// the older leaf to any log, so a store marks such a log for them to refuse.
// Nodes that are the leaves of neither format are not this function's to judge.
func InNewerLeafFormat(nodes [][]byte, first []byte) bool {
	if len(nodes) == 0 || len(first) == 0 {
		return false
	}
	format, err := mmr.DetectLeafFormat(nodes[0], first)
	return err == nil && format == mmr.LeafFormatMMR01
}

// MarshalWitness encodes one complete relational witness row.
func MarshalWitness(value cll.WitnessState) ([]byte, error) {
	wire, err := WitnessToWire(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(wire)
}

// UnmarshalWitness decodes and validates one complete relational witness row.
func UnmarshalWitness(h cll.Hash, data []byte) (cll.WitnessState, error) {
	var wire WireWitness
	if err := json.Unmarshal(data, &wire); err != nil {
		return cll.WitnessState{}, fmt.Errorf("%w: decode witness: %v", cll.ErrCorrupt, err)
	}
	return WitnessFromWire(h, wire)
}

func parseDecimal(value string) (uint64, error) {
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return 0, fmt.Errorf("invalid decimal")
	}
	return strconv.ParseUint(value, 10, 64)
}

// ParseDecimal decodes the canonical portable uint64 representation.
func ParseDecimal(value string) (uint64, error) { return parseDecimal(value) }

func validEntryHash(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == cll.EntryBytes && hex.EncodeToString(decoded) == value
}

package wal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// ShardedOptions configures a multi-lane sharded WAL.
type ShardedOptions struct {
	Options
	// Shards sets the number of independent WAL lanes (files + flusher loops).
	// Defaults to min(8, runtime.NumCPU()), clamped to [1, 32].
	Shards int
}

// ShardedStats aggregates telemetry across all WAL lanes.
type ShardedStats struct {
	Stats
	Shards    int    `json:"shards"`
	Encrypted bool   `json:"encrypted"`
	SyncMode  string `json:"sync_mode"`
}

// RecoveryState summarizes the crash-recovery state machine reconstructed by
// replaying all WAL lanes on startup.
type RecoveryState struct {
	AllEvents          []Record
	PendingEvents      []Record
	DLQEvents          []Record
	DeliveredCount     int
	FilteredCount      int
	DLQCount           int
	PendingCount       int
	RecoveredRecords   int64
	TruncatedTailBytes int64
}

// ShardedWAL distributes writes across N independent CRC32C-framed WAL lanes
// for multi-core checksum/AES-GCM scaling and parallel NVMe queue utilization.
type ShardedWAL struct {
	dir       string
	opts      ShardedOptions
	lanes     []*WAL
	legacyWAL *WAL // Optional read-only handle for v0.4.0 root-level segments
	rr        atomic.Uint64
	closed    atomic.Bool
}

// OpenSharded opens or creates a multi-lane sharded WAL in dir.
// If existing lane-XX subdirectories outnumber opts.Shards, all existing lanes
// are opened so no prior crash-recovery records are ever skipped.
func OpenSharded(dir string, opts ShardedOptions) (*ShardedWAL, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("wal: directory path is required")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("wal: mkdir %s: %w", dir, err)
	}

	shards := opts.Shards
	if shards <= 0 {
		// In strict SyncGroupCommit mode on single-NVMe filesystems, 1 unified
		// group-commit lane coalesces all writers into a single fsync barrier
		// (~2,300+ records/fsync, ~490K recs/s) without contending on the
		// filesystem journal lock across multiple files. Explicit Shards > 1
		// remains supported for multi-NVMe / striped volumes.
		if opts.SyncMode == SyncGroupCommit {
			shards = 1
		} else {
			shards = runtime.NumCPU()
			if shards > 4 {
				shards = 4
			}
			if shards < 1 {
				shards = 1
			}
		}
	}
	if shards > 32 {
		shards = 32
	}

	// Discover any existing lane-XX directories so restarts with fewer --shards
	// still recover every historical shard cleanly.
	existingMax := discoverExistingLaneCount(dir)
	if existingMax > shards {
		shards = existingMax
	}
	opts.Shards = shards

	lanes := make([]*WAL, shards)
	for i := 0; i < shards; i++ {
		laneDir := filepath.Join(dir, fmt.Sprintf("lane-%02d", i))
		w, err := Open(laneDir, opts.Options)
		if err != nil {
			for j := 0; j < i; j++ {
				_ = lanes[j].Close()
			}
			return nil, fmt.Errorf("wal: open lane %d: %w", i, err)
		}
		lanes[i] = w
	}

	// Backward compatibility: if root dir contains legacy v0.4.0 *.wal segments,
	// open them read-compatible so RecoverState replays them too.
	var legacy *WAL
	if legacyIDs, err := listSegmentIDs(dir); err == nil && len(legacyIDs) > 0 {
		if lw, lErr := Open(dir, opts.Options); lErr == nil {
			legacy = lw
		}
	}

	return &ShardedWAL{
		dir:       dir,
		opts:      opts,
		lanes:     lanes,
		legacyWAL: legacy,
	}, nil
}

// LaneCount returns the number of active WAL lanes.
func (s *ShardedWAL) LaneCount() int {
	return len(s.lanes)
}

// Append writes a single record to the next round-robin WAL lane.
func (s *ShardedWAL) Append(recType RecordType, payload []byte) error {
	if s.closed.Load() {
		return ErrClosed
	}
	idx := (s.rr.Add(1) - 1) % uint64(len(s.lanes))
	return s.lanes[idx].Append(recType, payload)
}

// AppendKey deterministically routes a record by key (e.g. event ID) via FNV-1a
// so lifecycle records for the same event land in the same WAL lane.
func (s *ShardedWAL) AppendKey(key string, recType RecordType, payload []byte) error {
	if s.closed.Load() {
		return ErrClosed
	}
	idx := fnv1a64(key) % uint64(len(s.lanes))
	return s.lanes[idx].Append(recType, payload)
}

// AppendBatch writes an entire batch of records to one round-robin WAL lane in
// a single group-commit fsync cycle.
func (s *ShardedWAL) AppendBatch(recType RecordType, payloads [][]byte) error {
	if len(payloads) == 0 {
		return nil
	}
	if s.closed.Load() {
		return ErrClosed
	}
	idx := (s.rr.Add(1) - 1) % uint64(len(s.lanes))
	return s.lanes[idx].AppendBatch(recType, payloads)
}

// AppendBatchLane writes an entire batch of records to a specific lane index.
func (s *ShardedWAL) AppendBatchLane(laneIdx uint64, recType RecordType, payloads [][]byte) error {
	if len(payloads) == 0 {
		return nil
	}
	if s.closed.Load() {
		return ErrClosed
	}
	return s.lanes[laneIdx%uint64(len(s.lanes))].AppendBatch(recType, payloads)
}

// ReplayAll replays every CRC32C-verified record across all lanes (plus any
// legacy root segments) in global chronological order by TimestampNs.
func (s *ShardedWAL) ReplayAll(fn func(Record) error) error {
	var all []Record
	collect := func(rec Record) error {
		all = append(all, rec)
		return nil
	}
	if s.legacyWAL != nil {
		if err := s.legacyWAL.Replay(collect); err != nil {
			return err
		}
	}
	for _, lane := range s.lanes {
		if err := lane.Replay(collect); err != nil {
			return err
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		return all[i].TimestampNs < all[j].TimestampNs
	})
	for _, rec := range all {
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}

// RecoverState replays all WAL lanes and reconstructs the exact delivery state
// machine: every RecordEvent whose event ID has NOT yet received a terminal
// RecordDelivered, RecordFiltered, or RecordDLQ marker is returned in
// PendingEvents so the gateway can automatically redeliver it after a crash.
func (s *ShardedWAL) RecoverState() (*RecoveryState, error) {
	st := &RecoveryState{}
	stats := s.Stats()
	st.RecoveredRecords = stats.RecoveredRecords
	st.TruncatedTailBytes = stats.TruncatedTailBytes

	type eventState uint8
	const (
		statePending eventState = iota
		stateDelivered
		stateFiltered
		stateDLQ
	)

	eventByID := make(map[string]Record)
	stateByID := make(map[string]eventState)
	dlqByID := make(map[string]Record)
	order := make([]string, 0, 256)

	err := s.ReplayAll(func(rec Record) error {
		id := extractRecordEventID(rec.Payload)
		switch rec.Type {
		case RecordEvent:
			st.AllEvents = append(st.AllEvents, rec)
			if id != "" {
				if _, exists := eventByID[id]; !exists {
					order = append(order, id)
				}
				eventByID[id] = rec
				stateByID[id] = statePending
			}
		case RecordDelivered:
			if id != "" {
				stateByID[id] = stateDelivered
				delete(dlqByID, id)
			}
		case RecordFiltered:
			if id != "" {
				stateByID[id] = stateFiltered
				delete(dlqByID, id)
			}
		case RecordDLQ:
			if id != "" {
				stateByID[id] = stateDLQ
				dlqByID[id] = rec
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, id := range order {
		switch stateByID[id] {
		case statePending:
			st.PendingEvents = append(st.PendingEvents, eventByID[id])
		case stateDelivered:
			st.DeliveredCount++
		case stateFiltered:
			st.FilteredCount++
		case stateDLQ:
			st.DLQCount++
			if dlqRec, ok := dlqByID[id]; ok {
				st.DLQEvents = append(st.DLQEvents, dlqRec)
			}
		}
	}
	st.PendingCount = len(st.PendingEvents)
	return st, nil
}

// Stats aggregates live durability and group-commit telemetry across all lanes.
func (s *ShardedWAL) Stats() ShardedStats {
	var agg Stats
	var maxFsyncMicros int64
	for _, lane := range s.lanes {
		ls := lane.Stats()
		agg.RecordsWritten += ls.RecordsWritten
		agg.BytesWritten += ls.BytesWritten
		agg.BatchesCommitted += ls.BatchesCommitted
		agg.FsyncCount += ls.FsyncCount
		agg.SegmentsActive += ls.SegmentsActive
		agg.RecoveredRecords += ls.RecoveredRecords
		agg.TruncatedTailBytes += ls.TruncatedTailBytes
		if ls.LastFsyncMicros > maxFsyncMicros {
			maxFsyncMicros = ls.LastFsyncMicros
		}
	}
	if s.legacyWAL != nil {
		ls := s.legacyWAL.Stats()
		agg.RecoveredRecords += ls.RecoveredRecords
		agg.TruncatedTailBytes += ls.TruncatedTailBytes
	}
	if agg.BatchesCommitted > 0 {
		agg.AvgBatchSize = float64(agg.RecordsWritten) / float64(agg.BatchesCommitted)
	}
	agg.LastFsyncMicros = maxFsyncMicros

	modeStr := "group_commit"
	switch s.opts.SyncMode {
	case SyncAsync:
		modeStr = "async"
	case SyncNone:
		modeStr = "none"
	}

	return ShardedStats{
		Stats:     agg,
		Shards:    len(s.lanes),
		Encrypted: len(s.opts.EncryptionKey) == 32,
		SyncMode:  modeStr,
	}
}

// Close flushes, fsyncs, and closes all WAL lanes in parallel.
func (s *ShardedWAL) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}

	for _, lane := range s.lanes {
		wg.Add(1)
		go func(w *WAL) {
			defer wg.Done()
			recordErr(w.Close())
		}(lane)
	}
	if s.legacyWAL != nil {
		wg.Add(1)
		go func(w *WAL) {
			defer wg.Done()
			recordErr(w.Close())
		}(s.legacyWAL)
	}
	wg.Wait()
	return firstErr
}

func discoverExistingLaneCount(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	maxIdx := -1
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "lane-") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(entry.Name(), "lane-"))
		if err == nil && n > maxIdx {
			maxIdx = n
		}
	}
	return maxIdx + 1
}

func fnv1a64(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

var (
	idKeyPattern      = []byte(`"id":"`)
	eventIDKeyPattern = []byte(`"event_id":"`)
)

// extractRecordEventID extracts the "id" or "event_id" string field from a WAL
// JSON payload using a fast byte scan with json.Unmarshal fallback.
func extractRecordEventID(payload []byte) string {
	if id := scanSimpleJSONStringField(payload, idKeyPattern); id != "" {
		return id
	}
	if id := scanSimpleJSONStringField(payload, eventIDKeyPattern); id != "" {
		return id
	}
	var obj struct {
		ID      string `json:"id"`
		EventID string `json:"event_id"`
	}
	if err := json.Unmarshal(payload, &obj); err == nil {
		if obj.ID != "" {
			return obj.ID
		}
		return obj.EventID
	}
	return ""
}

func scanSimpleJSONStringField(payload, pattern []byte) string {
	idx := bytes.Index(payload, pattern)
	if idx < 0 {
		return ""
	}
	start := idx + len(pattern)
	end := bytes.IndexByte(payload[start:], '"')
	if end <= 0 {
		return ""
	}
	val := payload[start : start+end]
	if bytes.IndexByte(val, '\\') >= 0 {
		return ""
	}
	return string(val)
}

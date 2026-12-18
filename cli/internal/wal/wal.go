package wal

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	magic0           = 'H'
	magic1           = 'G'
	formatVersion    = 1
	headerSize       = 20
	maxPayloadBytes  = 16 * 1024 * 1024 // 16 MiB safety cap per frame
	defaultSegBytes  = 64 * 1024 * 1024 // 64 MiB per segment
	defaultMaxSegs   = 16
	defaultBatchSize = 256
	defaultBatchWait = 750 * time.Microsecond
	queueCapacity    = 8192
)

// RecordType identifies the logical record stored inside a WAL frame.
type RecordType uint8

const (
	RecordEvent   RecordType = 1
	RecordAttempt RecordType = 2
	RecordDLQ     RecordType = 3
)

// SyncMode controls durability guarantees of Append calls.
type SyncMode uint8

const (
	// SyncGroupCommit coalesces concurrent Append calls into a single write +
	// fsync and returns to callers ONLY AFTER data is synced to stable storage.
	SyncGroupCommit SyncMode = iota
	// SyncAsync writes immediately to OS page cache and flushes via periodic
	// background fsync (higher peak throughput for non-strict local workloads).
	SyncAsync
	// SyncNone disables explicit fsync calls (for ephemeral benchmarking).
	SyncNone
)

// Options configures a segmented crash-safe WAL instance.
type Options struct {
	SyncMode        SyncMode
	MaxSegmentBytes int64
	MaxSegments     int
	MaxBatchSize    int
	MaxBatchWait    time.Duration
	AsyncSyncEvery  time.Duration
}

// Record represents a decoded WAL entry yielded during Replay.
type Record struct {
	Type        RecordType
	TimestampNs int64
	Payload     []byte
}

// Stats exposes live durability and group-commit telemetry.
type Stats struct {
	RecordsWritten     int64   `json:"records_written"`
	BytesWritten       int64   `json:"bytes_written"`
	BatchesCommitted   int64   `json:"batches_committed"`
	FsyncCount         int64   `json:"fsync_count"`
	AvgBatchSize       float64 `json:"avg_batch_size"`
	LastFsyncMicros    int64   `json:"last_fsync_micros"`
	SegmentsActive     int     `json:"segments_active"`
	RecoveredRecords   int64   `json:"recovered_records"`
	TruncatedTailBytes int64   `json:"truncated_tail_bytes"`
}

var (
	castagnoliTable = crc32.MakeTable(crc32.Castagnoli)
	ErrClosed       = errors.New("wal: closed")
	ErrPayloadLarge = errors.New("wal: payload exceeds 16 MiB frame limit")
)

type appendReq struct {
	recType RecordType
	tsNs    int64
	payload []byte
	done    chan error
}

// WAL is a crash-safe, hardware-CRC32C framed, segmented write-ahead log with
// adaptive group-commit fsync implemented strictly on the Go standard library.
type WAL struct {
	dir  string
	opts Options

	fileMu       sync.Mutex
	activeFile   *os.File
	activeSegID  uint64
	activeSize   int64
	segmentIDs   []uint64

	queue   chan *appendReq
	reqPool sync.Pool

	closed atomic.Bool
	stopCh chan struct{}
	wg     sync.WaitGroup

	recordsWritten     atomic.Int64
	bytesWritten       atomic.Int64
	batchesCommitted   atomic.Int64
	fsyncCount         atomic.Int64
	lastFsyncMicros    atomic.Int64
	recoveredRecords   atomic.Int64
	truncatedTailBytes atomic.Int64
	dirtyAsync         atomic.Bool
}

// Open opens or creates a WAL directory, validates existing segments, heals any
// torn tail frame left by a hard crash (kill -9 / power loss), and starts the
// adaptive group-commit flusher.
func Open(dir string, opts Options) (*WAL, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("wal: directory path is required")
	}
	if opts.MaxSegmentBytes <= 0 {
		opts.MaxSegmentBytes = defaultSegBytes
	}
	if opts.MaxSegments <= 0 {
		opts.MaxSegments = defaultMaxSegs
	}
	if opts.MaxBatchSize <= 0 {
		opts.MaxBatchSize = defaultBatchSize
	}
	if opts.MaxBatchWait <= 0 && opts.SyncMode == SyncGroupCommit {
		opts.MaxBatchWait = defaultBatchWait
	}
	if opts.AsyncSyncEvery <= 0 {
		opts.AsyncSyncEvery = 100 * time.Millisecond
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("wal: mkdir %s: %w", dir, err)
	}

	w := &WAL{
		dir:    dir,
		opts:   opts,
		queue:  make(chan *appendReq, queueCapacity),
		stopCh: make(chan struct{}),
	}
	w.reqPool.New = func() any {
		return &appendReq{done: make(chan error, 1)}
	}

	segIDs, err := listSegmentIDs(dir)
	if err != nil {
		return nil, err
	}

	if len(segIDs) == 0 {
		segIDs = []uint64{1}
	} else {
		// Validate and heal any torn tail frame in the latest segment.
		lastID := segIDs[len(segIDs)-1]
		healedRecords, truncatedBytes, err := healSegment(segmentPath(dir, lastID))
		if err != nil {
			return nil, fmt.Errorf("wal: heal segment %d: %w", lastID, err)
		}
		w.recoveredRecords.Store(healedRecords)
		w.truncatedTailBytes.Store(truncatedBytes)
	}

	activeID := segIDs[len(segIDs)-1]
	f, err := os.OpenFile(segmentPath(dir, activeID), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("wal: open active segment %d: %w", activeID, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("wal: stat active segment %d: %w", activeID, err)
	}

	w.activeFile = f
	w.activeSegID = activeID
	w.activeSize = fi.Size()
	w.segmentIDs = segIDs

	w.wg.Add(1)
	go w.flushLoop()

	if opts.SyncMode == SyncAsync {
		w.wg.Add(1)
		go w.asyncSyncLoop()
	}

	return w, nil
}

// Append durably appends a framed CRC32C record to the WAL. Under
// SyncGroupCommit, Append blocks until the encompassing batch is fsynced.
func (w *WAL) Append(recType RecordType, payload []byte) error {
	if w.closed.Load() {
		return ErrClosed
	}
	if len(payload) > maxPayloadBytes {
		return ErrPayloadLarge
	}

	req := w.reqPool.Get().(*appendReq)
	req.recType = recType
	req.tsNs = time.Now().UTC().UnixNano()
	req.payload = payload

	select {
	case w.queue <- req:
	case <-w.stopCh:
		w.reqPool.Put(req)
		return ErrClosed
	}

	err := <-req.done
	req.payload = nil
	w.reqPool.Put(req)
	return err
}

// Replay streams every valid CRC32C-verified record across all segments in
// chronological order. Safe to invoke right after Open().
func (w *WAL) Replay(fn func(Record) error) error {
	w.fileMu.Lock()
	segIDs := make([]uint64, len(w.segmentIDs))
	copy(segIDs, w.segmentIDs)
	w.fileMu.Unlock()

	var hdr [headerSize]byte
	for _, segID := range segIDs {
		p := segmentPath(w.dir, segID)
		f, err := os.Open(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("wal: open replay segment %d: %w", segID, err)
		}
		reader := bufio.NewReaderSize(f, 256*1024)
		for {
			_, err := io.ReadFull(reader, hdr[:])
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					break
				}
				_ = f.Close()
				return fmt.Errorf("wal: read header segment %d: %w", segID, err)
			}
			if hdr[0] != magic0 || hdr[1] != magic1 || hdr[2] != formatVersion {
				break
			}
			recType := RecordType(hdr[3])
			payLen := binary.LittleEndian.Uint32(hdr[4:8])
			wantCRC := binary.LittleEndian.Uint32(hdr[8:12])
			tsNs := int64(binary.LittleEndian.Uint64(hdr[12:20]))
			if payLen > maxPayloadBytes {
				break
			}
			payload := make([]byte, payLen)
			if _, err := io.ReadFull(reader, payload); err != nil {
				break
			}
			gotCRC := computeFrameCRC(hdr[2:8], hdr[12:20], payload)
			if gotCRC != wantCRC {
				break
			}
			if err := fn(Record{
				Type:        recType,
				TimestampNs: tsNs,
				Payload:     payload,
			}); err != nil {
				_ = f.Close()
				return err
			}
		}
		_ = f.Close()
	}
	return nil
}

// Stats returns a live snapshot of WAL write & group-commit metrics.
func (w *WAL) Stats() Stats {
	recs := w.recordsWritten.Load()
	batches := w.batchesCommitted.Load()
	avg := 0.0
	if batches > 0 {
		avg = float64(recs) / float64(batches)
	}
	w.fileMu.Lock()
	segs := len(w.segmentIDs)
	w.fileMu.Unlock()

	return Stats{
		RecordsWritten:     recs,
		BytesWritten:       w.bytesWritten.Load(),
		BatchesCommitted:   batches,
		FsyncCount:         w.fsyncCount.Load(),
		AvgBatchSize:       avg,
		LastFsyncMicros:    w.lastFsyncMicros.Load(),
		SegmentsActive:     segs,
		RecoveredRecords:   w.recoveredRecords.Load(),
		TruncatedTailBytes: w.truncatedTailBytes.Load(),
	}
}

// Close flushes all queued writes, syncs the active segment, and closes files.
func (w *WAL) Close() error {
	if !w.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(w.stopCh)
	w.wg.Wait()

	w.fileMu.Lock()
	defer w.fileMu.Unlock()
	if w.activeFile == nil {
		return nil
	}
	syncErr := w.activeFile.Sync()
	closeErr := w.activeFile.Close()
	w.activeFile = nil
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (w *WAL) flushLoop() {
	defer w.wg.Done()
	maxBatch := w.opts.MaxBatchSize
	batch := make([]*appendReq, 0, maxBatch)
	// Reusable contiguous write buffer avoids per-batch heap allocations.
	writeBuf := make([]byte, 0, 256*1024)
	lastBatchSize := 1

	for {
		batch = batch[:0]
		select {
		case first := <-w.queue:
			batch = append(batch, first)
		case <-w.stopCh:
			w.drainOnShutdown(&batch, &writeBuf)
			return
		}

		// Immediately drain any already-queued concurrent writers.
	drainNow:
		for len(batch) < maxBatch {
			select {
			case next := <-w.queue:
				batch = append(batch, next)
			default:
				break drainNow
			}
		}

		// Adaptive group-commit window: zero delay for isolated requests,
		// microsecond coalescing during concurrent bursts.
		if w.opts.SyncMode == SyncGroupCommit && w.opts.MaxBatchWait > 0 && len(batch) < maxBatch && (len(batch) > 1 || lastBatchSize > 1) {
			timer := time.NewTimer(w.opts.MaxBatchWait)
		coalesce:
			for len(batch) < maxBatch {
				select {
				case next := <-w.queue:
					batch = append(batch, next)
				case <-timer.C:
					break coalesce
				case <-w.stopCh:
					break coalesce
				}
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}

		lastBatchSize = len(batch)
		w.commitBatch(batch, &writeBuf)
	}
}

func (w *WAL) drainOnShutdown(batch *[]*appendReq, writeBuf *[]byte) {
	for {
		*batch = (*batch)[:0]
		for len(*batch) < w.opts.MaxBatchSize {
			select {
			case req := <-w.queue:
				*batch = append(*batch, req)
			default:
				if len(*batch) > 0 {
					w.commitBatch(*batch, writeBuf)
				}
				return
			}
		}
		w.commitBatch(*batch, writeBuf)
	}
}

func (w *WAL) commitBatch(batch []*appendReq, writeBuf *[]byte) {
	if len(batch) == 0 {
		return
	}
	totalLen := 0
	for _, req := range batch {
		totalLen += headerSize + len(req.payload)
	}
	buf := (*writeBuf)[:0]
	if cap(buf) < totalLen {
		buf = make([]byte, 0, totalLen)
	}

	var hdr [headerSize]byte
	hdr[0] = magic0
	hdr[1] = magic1
	hdr[2] = formatVersion

	for _, req := range batch {
		hdr[3] = byte(req.recType)
		binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(req.payload)))
		binary.LittleEndian.PutUint64(hdr[12:20], uint64(req.tsNs))
		crc := computeFrameCRC(hdr[2:8], hdr[12:20], req.payload)
		binary.LittleEndian.PutUint32(hdr[8:12], crc)

		buf = append(buf, hdr[:]...)
		buf = append(buf, req.payload...)
	}

	w.fileMu.Lock()
	var writeErr error
	if w.activeFile == nil {
		writeErr = ErrClosed
	} else {
		if w.activeSize+int64(len(buf)) > w.opts.MaxSegmentBytes && w.activeSize > 0 {
			if rotErr := w.rotateSegmentLocked(); rotErr != nil {
				writeErr = rotErr
			}
		}
		if writeErr == nil {
			n, err := w.activeFile.Write(buf)
			if err != nil {
				writeErr = err
			} else {
				w.activeSize += int64(n)
				if w.opts.SyncMode == SyncGroupCommit {
					syncStart := time.Now()
					if err := w.activeFile.Sync(); err != nil {
						writeErr = err
					} else {
						w.fsyncCount.Add(1)
						w.lastFsyncMicros.Store(time.Since(syncStart).Microseconds())
					}
				} else if w.opts.SyncMode == SyncAsync {
					w.dirtyAsync.Store(true)
				}
			}
		}
	}
	w.fileMu.Unlock()

	if cap(buf) <= 8*1024*1024 {
		*writeBuf = buf[:0]
	}

	if writeErr == nil {
		w.recordsWritten.Add(int64(len(batch)))
		w.bytesWritten.Add(int64(len(buf)))
		w.batchesCommitted.Add(1)
	}

	for _, req := range batch {
		req.done <- writeErr
	}
}

func (w *WAL) asyncSyncLoop() {
	defer w.wg.Done()
	ticker := time.NewTicker(w.opts.AsyncSyncEvery)
	defer ticker.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			if !w.dirtyAsync.Swap(false) {
				continue
			}
			w.fileMu.Lock()
			if w.activeFile != nil {
				start := time.Now()
				if err := w.activeFile.Sync(); err == nil {
					w.fsyncCount.Add(1)
					w.lastFsyncMicros.Store(time.Since(start).Microseconds())
				}
			}
			w.fileMu.Unlock()
		}
	}
}

func (w *WAL) rotateSegmentLocked() error {
	if w.activeFile != nil {
		if w.opts.SyncMode != SyncNone {
			_ = w.activeFile.Sync()
		}
		if err := w.activeFile.Close(); err != nil {
			return err
		}
		w.activeFile = nil
	}

	nextID := w.activeSegID + 1
	f, err := os.OpenFile(segmentPath(w.dir, nextID), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("wal: create segment %d: %w", nextID, err)
	}
	w.activeFile = f
	w.activeSegID = nextID
	w.activeSize = 0
	w.segmentIDs = append(w.segmentIDs, nextID)

	// Enforce segment retention cap by pruning oldest segments.
	for len(w.segmentIDs) > w.opts.MaxSegments {
		oldest := w.segmentIDs[0]
		w.segmentIDs = w.segmentIDs[1:]
		_ = os.Remove(segmentPath(w.dir, oldest))
	}
	return nil
}

func computeFrameCRC(meta []byte, ts []byte, payload []byte) uint32 {
	c := crc32.Update(0, castagnoliTable, meta)
	c = crc32.Update(c, castagnoliTable, ts)
	c = crc32.Update(c, castagnoliTable, payload)
	return c
}

func segmentPath(dir string, id uint64) string {
	return filepath.Join(dir, fmt.Sprintf("%010d.wal", id))
}

func listSegmentIDs(dir string) ([]uint64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("wal: readdir %s: %w", dir, err)
	}
	var ids []uint64
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".wal") {
			continue
		}
		base := strings.TrimSuffix(entry.Name(), ".wal")
		id, err := strconv.ParseUint(base, 10, 64)
		if err != nil {
			continue
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}

// healSegment scans a WAL segment, verifies every frame's CRC32C checksum, and
// truncates any trailing corrupted/torn frame so the file is safe to append.
func healSegment(path string) (validRecords int64, truncatedBytes int64, err error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	fileSize := fi.Size()
	if fileSize == 0 {
		return 0, 0, nil
	}

	reader := bufio.NewReaderSize(f, 256*1024)
	var hdr [headerSize]byte
	var validOffset int64
	payloadBuf := make([]byte, 0, 8192)

	for {
		_, rErr := io.ReadFull(reader, hdr[:])
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			// Torn header at tail.
			break
		}
		if hdr[0] != magic0 || hdr[1] != magic1 || hdr[2] != formatVersion {
			break
		}
		payLen := binary.LittleEndian.Uint32(hdr[4:8])
		wantCRC := binary.LittleEndian.Uint32(hdr[8:12])
		if payLen > maxPayloadBytes {
			break
		}
		if cap(payloadBuf) < int(payLen) {
			payloadBuf = make([]byte, payLen)
		} else {
			payloadBuf = payloadBuf[:payLen]
		}
		if _, pErr := io.ReadFull(reader, payloadBuf); pErr != nil {
			// Torn payload at tail.
			break
		}
		if computeFrameCRC(hdr[2:8], hdr[12:20], payloadBuf) != wantCRC {
			// Checksum mismatch at tail.
			break
		}
		validRecords++
		validOffset += headerSize + int64(payLen)
	}

	if validOffset < fileSize {
		truncatedBytes = fileSize - validOffset
		if err := f.Truncate(validOffset); err != nil {
			return validRecords, 0, fmt.Errorf("truncate torn tail at %d: %w", validOffset, err)
		}
		if err := f.Sync(); err != nil {
			return validRecords, truncatedBytes, err
		}
	}
	return validRecords, truncatedBytes, nil
}

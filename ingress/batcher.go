package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

const (
	batchIngestDefaultMaxSize  = 128
	batchIngestDefaultMaxWait  = 2 * time.Millisecond
	batchIngestDefaultWorkers  = 4
	batchIngestQueueCapacity   = 4096
)

var (
	batchCommitsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_batch_commits_total",
			Help: "Total number of group-commit batches executed by ingress.",
		},
		[]string{"outcome"},
	)
	batchSizeHistogram = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "hookguard_ingress_batch_size",
			Help:    "Number of webhook events persisted per group-commit batch.",
			Buckets: []float64{1, 2, 4, 8, 16, 32, 64, 128, 256, 512},
		},
	)
	batchFlushDurationSeconds = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "hookguard_ingress_batch_flush_duration_seconds",
			Help:    "End-to-end PostgreSQL + Redis pipeline flush duration per group-commit batch.",
			Buckets: prometheus.ExponentialBuckets(0.0005, 2, 12),
		},
	)
)

type batchIngestItem struct {
	endpointID      string
	eventID         string
	slug            string
	httpMethod      string
	headersJSON     []byte
	queryParamsJSON []byte
	payload         []byte
	payloadNonce    []byte
	encVersion      sql.NullString
	payloadSize     int64
	idempotencyKey  sql.NullString
	dedupeWindowSec int
	receivedAt      time.Time
	queueEnvelope   []byte
	done            chan error
}

type batchPersistFn func(ctx context.Context, batch []*batchIngestItem) error
type batchEnqueueFn func(ctx context.Context, batch []*batchIngestItem) error

// durableBatcher implements adaptive group-commit ingestion: single requests
// flush with zero artificial delay, while concurrent bursts automatically
// coalesce into a single PostgreSQL UNNEST INSERT (one WAL fsync) plus a single
// Redis pipelined XADD — strictly BEFORE any request returns 202 Accepted.
type durableBatcher struct {
	maxSize   int
	maxWait   time.Duration
	workers   int
	queue     chan *batchIngestItem
	persistFn batchPersistFn
	enqueueFn batchEnqueueFn

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup

	totalBatches atomic.Int64
	totalItems   atomic.Int64
}

var (
	batchIngestEnabled = true
	batchIngestMaxSize = batchIngestDefaultMaxSize
	batchIngestMaxWait = batchIngestDefaultMaxWait
	batchIngestWorkers = batchIngestDefaultWorkers
	ingressBatcher     *durableBatcher
)

func newDurableBatcher(maxSize int, maxWait time.Duration, workers int, persistFn batchPersistFn, enqueueFn batchEnqueueFn) *durableBatcher {
	if maxSize < 1 {
		maxSize = 1
	}
	if maxSize > 1024 {
		maxSize = 1024
	}
	if maxWait < 0 {
		maxWait = 0
	}
	if workers < 1 {
		workers = 1
	}
	if workers > 32 {
		workers = 32
	}
	if persistFn == nil {
		persistFn = persistIngressBatchPG
	}
	if enqueueFn == nil {
		enqueueFn = enqueueBatchRedisPipeline
	}
	b := &durableBatcher{
		maxSize:   maxSize,
		maxWait:   maxWait,
		workers:   workers,
		queue:     make(chan *batchIngestItem, batchIngestQueueCapacity),
		persistFn: persistFn,
		enqueueFn: enqueueFn,
		stopCh:    make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		b.wg.Add(1)
		go b.workerLoop()
	}
	return b
}

func (b *durableBatcher) Close() {
	b.stopOnce.Do(func() {
		close(b.stopCh)
	})
	b.wg.Wait()
}

func (b *durableBatcher) Submit(ctx context.Context, item *batchIngestItem) error {
	if item.done == nil {
		item.done = make(chan error, 1)
	}
	select {
	case b.queue <- item:
	case <-ctx.Done():
		return ctx.Err()
	case <-b.stopCh:
		return errors.New("ingress batcher shutting down")
	}
	select {
	case err := <-item.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *durableBatcher) workerLoop() {
	defer b.wg.Done()
	batch := make([]*batchIngestItem, 0, b.maxSize)
	lastBatchSize := 1

	for {
		batch = batch[:0]
		select {
		case first := <-b.queue:
			batch = append(batch, first)
		case <-b.stopCh:
			b.drainRemaining()
			return
		}

		// Non-blocking drain of already queued requests.
	drainNow:
		for len(batch) < b.maxSize {
			select {
			case next := <-b.queue:
				batch = append(batch, next)
			default:
				break drainNow
			}
		}

		// Adaptive coalescing: when traffic is low (single isolated request and
		// previous batch was also size 1), flush immediately with 0ms wait.
		// Under concurrent burst, wait up to maxWait to maximize WAL amortization.
		if b.maxWait > 0 && len(batch) < b.maxSize && (len(batch) > 1 || lastBatchSize > 1) {
			timer := time.NewTimer(b.maxWait)
		coalesce:
			for len(batch) < b.maxSize {
				select {
				case next := <-b.queue:
					batch = append(batch, next)
				case <-timer.C:
					break coalesce
				case <-b.stopCh:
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
		b.flushBatch(batch)
	}
}

func (b *durableBatcher) drainRemaining() {
	batch := make([]*batchIngestItem, 0, b.maxSize)
	for {
		batch = batch[:0]
		for len(batch) < b.maxSize {
			select {
			case item := <-b.queue:
				batch = append(batch, item)
			default:
				if len(batch) == 0 {
					return
				}
				b.flushBatch(batch)
				return
			}
		}
		b.flushBatch(batch)
	}
}

func (b *durableBatcher) flushBatch(batch []*batchIngestItem) {
	if len(batch) == 0 {
		return
	}
	start := time.Now()
	b.totalBatches.Add(1)
	b.totalItems.Add(int64(len(batch)))
	batchSizeHistogram.Observe(float64(len(batch)))

	baseCtx := ingressQueueBaseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	flushTimeout := 5*time.Second + redisWaitTimeout
	ctx, cancel := context.WithTimeout(baseCtx, flushTimeout)
	defer cancel()

	// Stage 1: Durable PostgreSQL write (strictly before Redis XADD and HTTP 202).
	if err := b.persistFn(ctx, batch); err != nil {
		// Isolate poisoned single rows if batch contained multiple items.
		if len(batch) > 1 {
			batchCommitsTotal.WithLabelValues("pg_fallback").Inc()
			good := make([]*batchIngestItem, 0, len(batch))
			for _, item := range batch {
				if singleErr := b.persistFn(ctx, []*batchIngestItem{item}); singleErr != nil {
					item.done <- singleErr
				} else {
					good = append(good, item)
				}
			}
			if len(good) == 0 {
				batchFlushDurationSeconds.Observe(time.Since(start).Seconds())
				return
			}
			batch = good
		} else {
			batchCommitsTotal.WithLabelValues("pg_error").Inc()
			batch[0].done <- err
			batchFlushDurationSeconds.Observe(time.Since(start).Seconds())
			return
		}
	}

	// Update post-persist dedupe cache before publishing to Redis.
	for _, item := range batch {
		if item.dedupeWindowSec > 0 && item.idempotencyKey.Valid && item.idempotencyKey.String != "" {
			recordDeduplicatedEventCache(item.endpointID, item.idempotencyKey.String, item.eventID, item.receivedAt)
		}
	}

	// Stage 2: Pipelined Redis Streams XADD (one TCP RTT for the entire batch).
	if err := b.enqueueFn(ctx, batch); err != nil {
		batchCommitsTotal.WithLabelValues("redis_error").Inc()
		for _, item := range batch {
			item.done <- err
		}
		batchFlushDurationSeconds.Observe(time.Since(start).Seconds())
		return
	}

	batchCommitsTotal.WithLabelValues("ok").Inc()
	batchFlushDurationSeconds.Observe(time.Since(start).Seconds())
	for _, item := range batch {
		item.done <- nil
	}
}

func persistIngressBatchPG(ctx context.Context, batch []*batchIngestItem) error {
	if dbClient == nil {
		return errors.New("database client is not initialized")
	}
	if len(batch) == 1 {
		item := batch[0]
		_, err := dbClient.ExecContext(ctx, `
			INSERT INTO events (id, endpoint_id, http_method, headers, query_params, payload, payload_nonce, encryption_version, payload_size_bytes, idempotency_key, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (id) DO NOTHING
		`, item.eventID, item.endpointID, item.httpMethod, item.headersJSON, item.queryParamsJSON, item.payload, item.payloadNonce, item.encVersion, item.payloadSize, item.idempotencyKey, item.receivedAt)
		if err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
		return nil
	}

	n := len(batch)
	ids := make([]string, n)
	endpointIDs := make([]string, n)
	methods := make([]string, n)
	headersArr := make([]string, n)
	queryArr := make([]string, n)
	payloads := make([][]byte, n)
	nonces := make([][]byte, n)
	encVersions := make([]sql.NullString, n)
	sizes := make([]int64, n)
	idemKeys := make([]sql.NullString, n)
	createdAts := make([]time.Time, n)

	for i, item := range batch {
		ids[i] = item.eventID
		endpointIDs[i] = item.endpointID
		methods[i] = item.httpMethod
		headersArr[i] = string(item.headersJSON)
		queryArr[i] = string(item.queryParamsJSON)
		payloads[i] = item.payload
		nonces[i] = item.payloadNonce
		encVersions[i] = item.encVersion
		sizes[i] = item.payloadSize
		idemKeys[i] = item.idempotencyKey
		createdAts[i] = item.receivedAt
	}

	_, err := dbClient.ExecContext(ctx, `
		INSERT INTO events (id, endpoint_id, http_method, headers, query_params, payload, payload_nonce, encryption_version, payload_size_bytes, idempotency_key, created_at)
		SELECT * FROM UNNEST(
			$1::uuid[],
			$2::uuid[],
			$3::text[],
			$4::jsonb[],
			$5::jsonb[],
			$6::bytea[],
			$7::bytea[],
			$8::text[],
			$9::bigint[],
			$10::text[],
			$11::timestamptz[]
		)
		ON CONFLICT (id) DO NOTHING
	`,
		pq.Array(ids),
		pq.Array(endpointIDs),
		pq.Array(methods),
		pq.Array(headersArr),
		pq.Array(queryArr),
		pq.Array(payloads),
		pq.Array(nonces),
		pq.Array(encVersions),
		pq.Array(sizes),
		pq.Array(idemKeys),
		pq.Array(createdAts),
	)
	if err != nil {
		return fmt.Errorf("batch insert %d events: %w", n, err)
	}
	return nil
}

func enqueueBatchRedisPipeline(ctx context.Context, batch []*batchIngestItem) error {
	if redisClient == nil {
		return errors.New("redis client is not initialized")
	}
	if len(batch) == 1 && redisWaitReplicas <= 0 {
		return redisClient.XAdd(ctx, &redis.XAddArgs{
			Stream: ingressStreamName,
			Values: map[string]interface{}{
				"payload": batch[0].queueEnvelope,
			},
		}).Err()
	}

	if redisWaitReplicas <= 0 {
		pipe := redisClient.Pipeline()
		for _, item := range batch {
			pipe.XAdd(ctx, &redis.XAddArgs{
				Stream: ingressStreamName,
				Values: map[string]interface{}{
					"payload": item.queueEnvelope,
				},
			})
		}
		_, err := pipe.Exec(ctx)
		return err
	}

	// Replica WAIT requires sending XADD + WAIT on the same connection.
	conn := redisClient.Conn()
	defer conn.Close()
	pipe := conn.Pipeline()
	for _, item := range batch {
		pipe.XAdd(ctx, &redis.XAddArgs{
			Stream: ingressStreamName,
			Values: map[string]interface{}{
				"payload": item.queueEnvelope,
			},
		})
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("redis pipelined XADD failed: %w", err)
	}
	ackedReplicas, err := conn.Wait(ctx, redisWaitReplicas, redisWaitTimeout).Result()
	if err != nil {
		return fmt.Errorf("redis WAIT failed: %w", err)
	}
	if int(ackedReplicas) < redisWaitReplicas {
		return fmt.Errorf("insufficient replica acks: got %d, required %d", ackedReplicas, redisWaitReplicas)
	}
	return nil
}

// buildDurableBatchItem prepares raw encrypted storage bytes directly (zero
// intermediate base64 decode round-trips) plus compact Redis queue envelope.
func buildDurableBatchItem(
	endpointID string,
	deliveryID string,
	slug string,
	httpMethod string,
	headers map[string][]string,
	queryParams url.Values,
	bodyData []byte,
	payloadSize int64,
	idempotencyKey string,
	dedupeWindowSec int,
	receivedAt time.Time,
) (*batchIngestItem, error) {
	if httpMethod == "" {
		httpMethod = "POST"
	}
	if headers == nil {
		headers = map[string][]string{}
	}
	headersJSON, err := json.Marshal(headers)
	if err != nil {
		return nil, fmt.Errorf("marshal headers: %w", err)
	}

	var storagePayload []byte
	var storageNonce []byte
	var storageEncVer sql.NullString
	storageHeadersJSON := headersJSON

	if len(encryptionKey) > 0 {
		hdrCipher, hdrNonce, err := encryptRawAESGCM(headersJSON)
		if err != nil {
			return nil, fmt.Errorf("encrypt headers: %w", err)
		}
		payCipher, payNonce, err := encryptRawAESGCM(bodyData)
		if err != nil {
			return nil, fmt.Errorf("encrypt payload: %w", err)
		}
		headersEnvelope := encryptedHeadersEnvelope{
			HookGuardEncrypted: true,
			Version:            encryptionVersion,
			Nonce:              base64.StdEncoding.EncodeToString(hdrNonce),
			Ciphertext:         base64.StdEncoding.EncodeToString(hdrCipher),
		}
		storageHeadersJSON, err = json.Marshal(headersEnvelope)
		if err != nil {
			return nil, fmt.Errorf("marshal encrypted headers envelope: %w", err)
		}
		storagePayload = payCipher
		storageNonce = payNonce
		storageEncVer = sql.NullString{String: encryptionVersion, Valid: true}
	} else {
		// Copy payload bytes out of pooled read buffer before returning to caller.
		storagePayload = make([]byte, len(bodyData))
		copy(storagePayload, bodyData)
	}

	var queryParamsJSON []byte
	if len(queryParams) == 0 {
		queryParamsJSON = []byte("{}")
	} else {
		queryParamsJSON, err = json.Marshal(queryParams)
		if err != nil {
			return nil, fmt.Errorf("marshal query params: %w", err)
		}
	}

	var idemNull sql.NullString
	if cleaned := sanitizeIdempotencyKey(idempotencyKey); cleaned != "" {
		idemNull = sql.NullString{String: cleaned, Valid: true}
	}

	queueEnvelope, err := json.Marshal(EventPayload{
		DeliveryID:  deliveryID,
		EventID:     deliveryID,
		Slug:        slug,
		HTTPMethod:  httpMethod,
		PayloadSize: payloadSize,
		ReceivedAt:  receivedAt,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal queue envelope: %w", err)
	}

	return &batchIngestItem{
		endpointID:      strings.TrimSpace(endpointID),
		eventID:         deliveryID,
		slug:            slug,
		httpMethod:      httpMethod,
		headersJSON:     storageHeadersJSON,
		queryParamsJSON: queryParamsJSON,
		payload:         storagePayload,
		payloadNonce:    storageNonce,
		encVersion:      storageEncVer,
		payloadSize:     payloadSize,
		idempotencyKey:  idemNull,
		dedupeWindowSec: dedupeWindowSec,
		receivedAt:      receivedAt,
		queueEnvelope:   queueEnvelope,
		done:            make(chan error, 1),
	}, nil
}

func startIngressBatcher() {
	batchIngestEnabled = parseBoolEnv("INGRESS_BATCH_INGEST_ENABLED", true)
	batchIngestMaxSize = parsePositiveIntEnv("INGRESS_BATCH_MAX_SIZE", batchIngestDefaultMaxSize)
	if batchIngestMaxSize > 1024 {
		batchIngestMaxSize = 1024
	}
	batchWaitMs := parseNonNegativeIntEnv("INGRESS_BATCH_MAX_WAIT_MS", int(batchIngestDefaultMaxWait.Milliseconds()))
	if batchWaitMs > 50 {
		batchWaitMs = 50
	}
	batchIngestMaxWait = time.Duration(batchWaitMs) * time.Millisecond
	batchIngestWorkers = parsePositiveIntEnv("INGRESS_BATCH_WORKERS", batchIngestDefaultWorkers)
	if batchIngestWorkers > 32 {
		batchIngestWorkers = 32
	}

	if !batchIngestEnabled || dbClient == nil || redisClient == nil {
		slog.Info("Ingress group-commit batcher disabled",
			"enabled", batchIngestEnabled,
			"has_db", dbClient != nil,
			"has_redis", redisClient != nil,
		)
		return
	}
	ingressBatcher = newDurableBatcher(batchIngestMaxSize, batchIngestMaxWait, batchIngestWorkers, persistIngressBatchPG, enqueueBatchRedisPipeline)
	slog.Info("Ingress adaptive group-commit batcher started",
		"max_size", batchIngestMaxSize,
		"max_wait_ms", batchWaitMs,
		"workers", batchIngestWorkers,
	)
}

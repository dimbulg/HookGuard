package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

func init() {
	uuid.EnableRandPool()
	for i := range forwarderHMACShards {
		forwarderHMACShards[i].pools = make(map[[32]byte]*fwdKeyedMACPool, 16)
	}
}

type fwdCachedAEAD struct {
	key  [32]byte
	aead cipher.AEAD
}

var forwarderAESGCM atomic.Pointer[fwdCachedAEAD]

func getForwarderAESGCM() (cipher.AEAD, error) {
	if len(encryptionKey) == 0 {
		return nil, errEncryptionKeyMissing
	}
	if len(encryptionKey) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(encryptionKey))
	}
	var keyArr [32]byte
	copy(keyArr[:], encryptionKey)

	if entry := forwarderAESGCM.Load(); entry != nil && entry.key == keyArr {
		return entry.aead, nil
	}
	block, err := aes.NewCipher(keyArr[:])
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	forwarderAESGCM.Store(&fwdCachedAEAD{key: keyArr, aead: gcm})
	return gcm, nil
}

const (
	fwdHMACShardCount = 32
	fwdHMACShardMask  = fwdHMACShardCount - 1
	fwdMaxHMACPools   = 4096
)

type fwdPooledHMAC struct {
	mac     hash.Hash
	sum     [sha256.Size]byte
	scratch [128]byte
}

type fwdKeyedMACPool struct {
	secret string
	key    []byte
	pool   sync.Pool
}

type fwdHMACShard struct {
	mu    sync.RWMutex
	pools map[[32]byte]*fwdKeyedMACPool
}

var forwarderHMACShards [fwdHMACShardCount]fwdHMACShard

func fwdSHA256StringStack(s string) [32]byte {
	var buf [128]byte
	if len(s) <= len(buf) {
		n := copy(buf[:], s)
		return sha256.Sum256(buf[:n])
	}
	return sha256.Sum256([]byte(s))
}

func getForwarderStandardWebhookPool(secret string) (*sync.Pool, error) {
	trimmed := trimASCIISpaceFwd(secret)
	if trimmed == "" {
		return nil, errors.New("empty outbound signing secret")
	}
	h := fwdSHA256StringStack(trimmed)
	shard := &forwarderHMACShards[h[0]&fwdHMACShardMask]

	shard.mu.RLock()
	entry, ok := shard.pools[h]
	shard.mu.RUnlock()
	if ok && entry.secret == trimmed {
		return &entry.pool, nil
	}

	key, err := decodeStandardWebhookSigningKey(trimmed)
	if err != nil {
		return nil, err
	}
	newEntry := &fwdKeyedMACPool{secret: trimmed, key: key}
	newEntry.pool.New = func() any {
		return &fwdPooledHMAC{mac: hmac.New(sha256.New, newEntry.key)}
	}

	shard.mu.Lock()
	if existing, exists := shard.pools[h]; exists && existing.secret == trimmed {
		shard.mu.Unlock()
		return &existing.pool, nil
	}
	if len(shard.pools) >= fwdMaxHMACPools/fwdHMACShardCount {
		clear(shard.pools)
	}
	shard.pools[h] = newEntry
	shard.mu.Unlock()
	return &newEntry.pool, nil
}

func fwdWriteStringToHash(h hash.Hash, s string, scratch *[128]byte) {
	for len(s) > 0 {
		n := copy(scratch[:], s)
		_, _ = h.Write(scratch[:n])
		s = s[n:]
	}
}

// signStandardWebhookFast computes both Standard Webhooks v1.0 signature and
// legacy sha256 hex digest using a single pooled hmac.Hash (Reset between the
// two digests) and zero payload copies.
func signStandardWebhookFast(secret string, webhookID string, tsStr string, payload []byte) (standardSig string, hexSig string, err error) {
	pool, err := getForwarderStandardWebhookPool(secret)
	if err != nil {
		return "", "", err
	}
	pm := pool.Get().(*fwdPooledHMAC)
	defer pool.Put(pm)

	// 1. Standard Webhooks v1.0: HMAC-SHA256(key, "<id>.<ts>.<payload>")
	pm.mac.Reset()
	fwdWriteStringToHash(pm.mac, webhookID, &pm.scratch)
	pm.scratch[0] = '.'
	_, _ = pm.mac.Write(pm.scratch[:1])
	fwdWriteStringToHash(pm.mac, tsStr, &pm.scratch)
	pm.scratch[0] = '.'
	_, _ = pm.mac.Write(pm.scratch[:1])
	_, _ = pm.mac.Write(payload)
	pm.mac.Sum(pm.sum[:0])

	var stdBuf [3 + 44]byte
	stdBuf[0] = 'v'
	stdBuf[1] = '1'
	stdBuf[2] = ','
	base64.StdEncoding.Encode(stdBuf[3:], pm.sum[:])
	standardSig = string(stdBuf[:])

	// 2. Convenience raw payload HMAC: sha256=<hex>
	pm.mac.Reset()
	_, _ = pm.mac.Write(payload)
	pm.mac.Sum(pm.sum[:0])

	var hexBuf [7 + 64]byte
	copy(hexBuf[:7], "sha256=")
	hex.Encode(hexBuf[7:], pm.sum[:])
	hexSig = string(hexBuf[:])

	return standardSig, hexSig, nil
}

func trimASCIISpaceFwd(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r' || s[end-1] == '\n') {
		end--
	}
	return s[start:end]
}

var privateNetipPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func isPrivateNetipAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		b := addr.As4()
		switch b[0] {
		case 0, 10, 127:
			return true
		case 172:
			return b[1] >= 16 && b[1] <= 31
		case 192:
			return b[1] == 168
		case 169:
			return b[1] == 254
		case 100:
			return b[1] >= 64 && b[1] <= 127
		case 198:
			return b[1] == 18 || b[1] == 19
		default:
			return false
		}
	}
	for _, p := range privateNetipPrefixes[8:] {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isPrivateIPFast checks whether an IP string belongs to any private,
// loopback, link-local, or CGNAT range with zero heap allocations.
func isPrivateIPFast(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return isPrivateNetipAddr(addr)
}

func hasASCIISuffixFold(s, suffix string) bool {
	if len(s) < len(suffix) {
		return false
	}
	off := len(s) - len(suffix)
	for i := 0; i < len(suffix); i++ {
		c := s[off+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != suffix[i] {
			return false
		}
	}
	return true
}

func isASCIIEqualFold(s, lowerTarget string) bool {
	if len(s) != len(lowerTarget) {
		return false
	}
	for i := 0; i < len(lowerTarget); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerTarget[i] {
			return false
		}
	}
	return true
}

func matchesRFC1918HostPrefix172(h string) bool {
	// Matches ^172\.(1[6-9]|2[0-9]|3[01])\.
	if len(h) < 7 || h[0] != '1' || h[1] != '7' || h[2] != '2' || h[3] != '.' || h[6] != '.' {
		return false
	}
	d1, d2 := h[4], h[5]
	switch d1 {
	case '1':
		return d2 >= '6' && d2 <= '9'
	case '2':
		return d2 >= '0' && d2 <= '9'
	case '3':
		return d2 == '0' || d2 == '1'
	default:
		return false
	}
}

// isBlockedHostFast performs the same defence-in-depth SSRF checks as
// isBlockedHost without heap allocations for public hostnames.
func isBlockedHostFast(hostname string) bool {
	h := trimASCIISpaceFwd(hostname)
	if h == "" {
		return true
	}
	if len(ssrfAllowlistedHosts) > 0 && isHostAllowlisted(h) {
		return false
	}
	// Strip optional IPv6 brackets when checking literal IPs.
	ipCandidate := h
	if len(ipCandidate) >= 2 && ipCandidate[0] == '[' && ipCandidate[len(ipCandidate)-1] == ']' {
		ipCandidate = ipCandidate[1 : len(ipCandidate)-1]
	}
	// Fast check: only attempt netip.ParseAddr when first byte can start an IPv4/IPv6 literal.
	c0 := ipCandidate[0]
	if (c0 >= '0' && c0 <= '9') || c0 == ':' || strings.IndexByte(ipCandidate, ':') >= 0 {
		if addr, err := netip.ParseAddr(ipCandidate); err == nil {
			return isPrivateNetipAddr(addr)
		}
	}
	if isASCIIEqualFold(h, "localhost") {
		return true
	}
	if strings.HasPrefix(h, "10.") || strings.HasPrefix(h, "192.168.") || strings.HasPrefix(h, "169.254.") {
		return true
	}
	if matchesRFC1918HostPrefix172(h) {
		return true
	}
	if hasASCIISuffixFold(h, ".internal") || hasASCIISuffixFold(h, ".local") {
		return true
	}
	return false
}

// Fanout targets cache eliminates one PostgreSQL SELECT per event on hot endpoints.
type fanoutTargetsCacheEntry struct {
	targets   []deliveryTarget
	expiresAt time.Time
}

var (
	fanoutTargetsCacheMu     sync.RWMutex
	fanoutTargetsCache       = map[string]fanoutTargetsCacheEntry{}
	fanoutTargetsCacheLastGC time.Time
)

func getCachedFanoutTargets(endpointID string, now time.Time) ([]deliveryTarget, bool) {
	if endpointCacheTTL <= 0 || endpointCacheMaxEntries <= 0 || endpointID == "" {
		return nil, false
	}
	fanoutTargetsCacheMu.RLock()
	entry, ok := fanoutTargetsCache[endpointID]
	fanoutTargetsCacheMu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return nil, false
	}
	return entry.targets, true
}

func setCachedFanoutTargets(endpointID string, extraTargets []deliveryTarget, now time.Time) {
	if endpointCacheTTL <= 0 || endpointCacheMaxEntries <= 0 || endpointID == "" {
		return
	}
	fanoutTargetsCacheMu.Lock()
	if now.Sub(fanoutTargetsCacheLastGC) >= time.Minute || len(fanoutTargetsCache) >= endpointCacheMaxEntries {
		for k, v := range fanoutTargetsCache {
			if now.After(v.expiresAt) {
				delete(fanoutTargetsCache, k)
			}
		}
		fanoutTargetsCacheLastGC = now
	}
	if len(fanoutTargetsCache) < endpointCacheMaxEntries {
		fanoutTargetsCache[endpointID] = fanoutTargetsCacheEntry{
			targets:   extraTargets,
			expiresAt: now.Add(endpointCacheTTL),
		}
	}
	fanoutTargetsCacheMu.Unlock()
}

// xackBatcher coalesces concurrent Redis XACK calls into pipelined multi-ID
// XACK commands (e.g., XACK events_queue forwarder_group id1 id2 ... id64)
// while flushing isolated single acks with zero artificial delay.
type xackRequest struct {
	msgID string
	done  chan error
}

type xackBatcher struct {
	queue  chan xackRequest
	stopCh chan struct{}
	wg     sync.WaitGroup
	once   sync.Once
}

var forwarderAckBatcher *xackBatcher

func startForwarderAckBatcher() {
	if redisClient == nil {
		return
	}
	b := &xackBatcher{
		queue:  make(chan xackRequest, 2048),
		stopCh: make(chan struct{}),
	}
	b.wg.Add(1)
	go b.loop()
	forwarderAckBatcher = b
}

func stopForwarderAckBatcher() {
	if forwarderAckBatcher == nil {
		return
	}
	b := forwarderAckBatcher
	forwarderAckBatcher = nil
	b.once.Do(func() { close(b.stopCh) })
	b.wg.Wait()
}

func (b *xackBatcher) Ack(msgID string) error {
	req := xackRequest{msgID: msgID, done: make(chan error, 1)}
	select {
	case b.queue <- req:
	case <-b.stopCh:
		return ackMessageDirect(msgID)
	}
	return <-req.done
}

func (b *xackBatcher) loop() {
	defer b.wg.Done()
	const maxBatch = 64
	batch := make([]xackRequest, 0, maxBatch)
	ids := make([]string, 0, maxBatch)

	for {
		batch = batch[:0]
		select {
		case first := <-b.queue:
			batch = append(batch, first)
		case <-b.stopCh:
			b.drain()
			return
		}

	drainReady:
		for len(batch) < maxBatch {
			select {
			case next := <-b.queue:
				batch = append(batch, next)
			default:
				break drainReady
			}
		}

		ids = ids[:0]
		for i := range batch {
			ids = append(ids, batch[i].msgID)
		}
		err := ackMessageBatch(ids)
		if err != nil && len(batch) > 1 {
			for i := range batch {
				batch[i].done <- ackMessageDirect(batch[i].msgID)
			}
			continue
		}
		for i := range batch {
			batch[i].done <- err
		}
	}
}

func (b *xackBatcher) drain() {
	for {
		select {
		case req := <-b.queue:
			req.done <- ackMessageDirect(req.msgID)
		default:
			return
		}
	}
}

func ackMessageBatch(msgIDs []string) error {
	if redisClient == nil {
		return errors.New("redis client is not initialized")
	}
	if len(msgIDs) == 0 {
		return nil
	}
	delay := ackRetryBaseDelay
	var lastErr error
	for attempt := 1; attempt <= ackRetryAttempts; attempt++ {
		ackCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := redisClient.XAck(ackCtx, streamName, forwarderGroup, msgIDs...).Err()
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		streamAckFailuresTotal.Inc()
		slog.Warn("Failed to batch-ack messages", "count", len(msgIDs), "attempt", attempt, "error", err)
		if attempt == ackRetryAttempts {
			break
		}
		time.Sleep(delay)
		delay *= 2
		if delay > 500*time.Millisecond {
			delay = 500 * time.Millisecond
		}
	}
	return fmt.Errorf("batch xack failed after %d attempts: %w", ackRetryAttempts, lastErr)
}

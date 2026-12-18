package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"hash/fnv"
	"io"
	"sync"
	"sync/atomic"
)

const (
	noncePoolBufSize    = 4096
	maxCachedHMACPools  = 4096
	hmacPoolShardCount  = 32
	hmacPoolShardMask   = hmacPoolShardCount - 1
)

type cachedAEADEntry struct {
	key  [32]byte
	aead cipher.AEAD
}

var cachedAESGCM atomic.Pointer[cachedAEADEntry]

func getCachedAESGCM() (cipher.AEAD, error) {
	if len(encryptionKey) == 0 {
		return nil, errors.New("encryption key is not configured")
	}
	if len(encryptionKey) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(encryptionKey))
	}
	var keyArr [32]byte
	copy(keyArr[:], encryptionKey)

	if entry := cachedAESGCM.Load(); entry != nil && entry.key == keyArr {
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
	cachedAESGCM.Store(&cachedAEADEntry{key: keyArr, aead: gcm})
	return gcm, nil
}

// bufferedNonceReader amortizes crypto/rand syscalls across 341 AES-GCM nonces
// per 4 KiB refill while preserving full CSPRNG entropy per nonce.
type bufferedNonceReader struct {
	buf [noncePoolBufSize]byte
	pos int
}

var nonceReaderPool = sync.Pool{
	New: func() any {
		return &bufferedNonceReader{pos: noncePoolBufSize}
	},
}

func fillRandomNonce(dst []byte) error {
	r := nonceReaderPool.Get().(*bufferedNonceReader)
	if r.pos+len(dst) > len(r.buf) {
		if _, err := io.ReadFull(cryptorand.Reader, r.buf[:]); err != nil {
			r.pos = len(r.buf)
			nonceReaderPool.Put(r)
			return err
		}
		r.pos = 0
	}
	copy(dst, r.buf[r.pos:r.pos+len(dst)])
	r.pos += len(dst)
	nonceReaderPool.Put(r)
	return nil
}

// encryptRawAESGCM encrypts plaintext into raw ciphertext+tag and a 12-byte
// nonce without intermediate base64 encoding, using a cached cipher.AEAD.
func encryptRawAESGCM(plaintext []byte) (ciphertext []byte, nonce []byte, err error) {
	gcm, err := getCachedAESGCM()
	if err != nil {
		return nil, nil, err
	}
	nonceSize := gcm.NonceSize()
	// Allocate nonce + ciphertext contiguously in a single allocation.
	combined := make([]byte, nonceSize, nonceSize+len(plaintext)+gcm.Overhead())
	nonce = combined[:nonceSize:nonceSize]
	if err := fillRandomNonce(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}
	out := gcm.Seal(combined[nonceSize:], nonce, plaintext, nil)
	return out, nonce, nil
}

// encryptRawAESGCMInto encrypts plaintext into a caller-provided buffer when
// possible, returning slices aliasing dst. Useful for ultra-hot paths.
func encryptRawAESGCMInto(dst []byte, plaintext []byte) (ciphertext []byte, nonce []byte, err error) {
	gcm, err := getCachedAESGCM()
	if err != nil {
		return nil, nil, err
	}
	nonceSize := gcm.NonceSize()
	needed := nonceSize + len(plaintext) + gcm.Overhead()
	if cap(dst) < needed {
		dst = make([]byte, nonceSize, needed)
	} else {
		dst = dst[:nonceSize]
	}
	nonce = dst[:nonceSize:nonceSize]
	if err := fillRandomNonce(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext = gcm.Seal(dst[nonceSize:], nonce, plaintext, nil)
	return ciphertext, nonce, nil
}

// encryptToBlob encrypts plaintext to a base64-encoded encryptedBlob using the
// cached cipher.AEAD and pooled CSPRNG nonce generator.
func encryptToBlobFast(plaintext []byte) (*encryptedBlob, error) {
	gcm, err := getCachedAESGCM()
	if err != nil {
		return nil, err
	}
	var nonceBuf [aesGCMNonceSize]byte
	if err := fillRandomNonce(nonceBuf[:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	cipherBufPtr := cipherScratchPool.Get().(*[]byte)
	cipherBuf := *cipherBufPtr
	needed := len(plaintext) + gcm.Overhead()
	if cap(cipherBuf) < needed {
		cipherBuf = make([]byte, 0, needed)
	} else {
		cipherBuf = cipherBuf[:0]
	}
	ciphertext := gcm.Seal(cipherBuf, nonceBuf[:], plaintext, nil)

	var nonceB64 [16]byte
	base64.StdEncoding.Encode(nonceB64[:], nonceBuf[:])
	ctB64 := base64.StdEncoding.EncodeToString(ciphertext)

	if cap(ciphertext) <= 256*1024 {
		*cipherBufPtr = ciphertext[:0]
		cipherScratchPool.Put(cipherBufPtr)
	}

	return &encryptedBlob{
		Nonce:      string(nonceB64[:]),
		Ciphertext: ctB64,
	}, nil
}

var cipherScratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 8192)
		return &b
	},
}

// hmacPoolShard caches sync.Pool instances of pre-keyed hmac.Hash objects so
// hot-path webhook signature verification avoids allocating inner/outer SHA-256
// states on every request.
type hmacPoolShard struct {
	mu    sync.RWMutex
	pools map[[32]byte]*keyedMACPool
}

type pooledHMAC struct {
	mac     hash.Hash
	sum     [sha256.Size]byte
	scratch [128]byte
}

type keyedMACPool struct {
	key  []byte
	pool sync.Pool
}

var hmacShards [hmacPoolShardCount]hmacPoolShard

func init() {
	for i := range hmacShards {
		hmacShards[i].pools = make(map[[32]byte]*keyedMACPool, 16)
	}
}

func sha256StringStack(s string) [32]byte {
	var buf [128]byte
	if len(s) <= len(buf) {
		n := copy(buf[:], s)
		return sha256.Sum256(buf[:n])
	}
	return sha256.Sum256([]byte(s))
}

func bytesEqualString(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}

func getHMACSHA256PoolString(key string) *sync.Pool {
	keyHash := sha256StringStack(key)
	shard := &hmacShards[keyHash[0]&hmacPoolShardMask]

	shard.mu.RLock()
	entry, ok := shard.pools[keyHash]
	shard.mu.RUnlock()
	if ok && bytesEqualString(entry.key, key) {
		return &entry.pool
	}

	keyCopy := []byte(key)
	newEntry := &keyedMACPool{key: keyCopy}
	newEntry.pool.New = func() any {
		return &pooledHMAC{mac: hmac.New(sha256.New, newEntry.key)}
	}

	shard.mu.Lock()
	if existing, exists := shard.pools[keyHash]; exists && bytesEqualString(existing.key, key) {
		shard.mu.Unlock()
		return &existing.pool
	}
	if len(shard.pools) >= maxCachedHMACPools/hmacPoolShardCount {
		clear(shard.pools)
	}
	shard.pools[keyHash] = newEntry
	shard.mu.Unlock()
	return &newEntry.pool
}

func getHMACSHA256Pool(key []byte) *sync.Pool {
	keyHash := sha256.Sum256(key)
	shard := &hmacShards[keyHash[0]&hmacPoolShardMask]

	shard.mu.RLock()
	entry, ok := shard.pools[keyHash]
	shard.mu.RUnlock()
	if ok && bytesEqualConstantLen(entry.key, key) {
		return &entry.pool
	}

	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	newEntry := &keyedMACPool{key: keyCopy}
	newEntry.pool.New = func() any {
		return &pooledHMAC{mac: hmac.New(sha256.New, newEntry.key)}
	}

	shard.mu.Lock()
	if existing, exists := shard.pools[keyHash]; exists && bytesEqualConstantLen(existing.key, key) {
		shard.mu.Unlock()
		return &existing.pool
	}
	if len(shard.pools) >= maxCachedHMACPools/hmacPoolShardCount {
		clear(shard.pools)
	}
	shard.pools[keyHash] = newEntry
	shard.mu.Unlock()
	return &newEntry.pool
}

func bytesEqualConstantLen(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// computeHMACSHA256Parts writes up to three byte slices into a pooled
// HMAC-SHA256 instance without allocating a concatenated payload buffer.
func computeHMACSHA256Parts(key []byte, dst *[sha256.Size]byte, p1, p2, p3 []byte) {
	pool := getHMACSHA256Pool(key)
	pm := pool.Get().(*pooledHMAC)
	pm.mac.Reset()
	if len(p1) > 0 {
		_, _ = pm.mac.Write(p1)
	}
	if len(p2) > 0 {
		_, _ = pm.mac.Write(p2)
	}
	if len(p3) > 0 {
		_, _ = pm.mac.Write(p3)
	}
	pm.mac.Sum(pm.sum[:0])
	*dst = pm.sum
	pool.Put(pm)
}

// computeHMACSHA256StringParts computes HMAC-SHA256 over string prefix parts
// plus raw payload bytes without copying payload or allocating heap buffers.
func computeHMACSHA256StringParts(key []byte, dst *[sha256.Size]byte, s1 string, sep byte, s2 string, sep2 byte, payload []byte) {
	pool := getHMACSHA256Pool(key)
	computeHMACSHA256WithPool(pool, dst, s1, sep, s2, sep2, payload)
}

func computeHMACSHA256StringKeyParts(key string, dst *[sha256.Size]byte, s1 string, sep byte, s2 string, sep2 byte, payload []byte) {
	pool := getHMACSHA256PoolString(key)
	computeHMACSHA256WithPool(pool, dst, s1, sep, s2, sep2, payload)
}

func computeHMACSHA256WithPool(pool *sync.Pool, dst *[sha256.Size]byte, s1 string, sep byte, s2 string, sep2 byte, payload []byte) {
	pm := pool.Get().(*pooledHMAC)
	pm.mac.Reset()
	if len(s1) > 0 {
		writeStringToHash(pm.mac, s1, &pm.scratch)
	}
	if sep != 0 {
		pm.scratch[0] = sep
		_, _ = pm.mac.Write(pm.scratch[:1])
	}
	if len(s2) > 0 {
		writeStringToHash(pm.mac, s2, &pm.scratch)
	}
	if sep2 != 0 {
		pm.scratch[0] = sep2
		_, _ = pm.mac.Write(pm.scratch[:1])
	}
	if len(payload) > 0 {
		_, _ = pm.mac.Write(payload)
	}
	pm.mac.Sum(pm.sum[:0])
	*dst = pm.sum
	pool.Put(pm)
}

func writeStringToHash(h hash.Hash, s string, scratch *[128]byte) {
	for len(s) > 0 {
		n := copy(scratch[:], s)
		_, _ = h.Write(scratch[:n])
		s = s[n:]
	}
}

// singleflightGroup deduplicates concurrent in-flight policy lookups per slug
// to eliminate thundering-herd DB storms when cache TTLs expire under burst load.
type singleflightCall struct {
	wg  sync.WaitGroup
	val ingressEndpointPolicy
	ok  bool
	err error
}

type policySingleflight struct {
	mu    sync.Mutex
	calls map[string]*singleflightCall
}

func (g *policySingleflight) Do(key string, fn func() (ingressEndpointPolicy, bool, error)) (ingressEndpointPolicy, bool, error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*singleflightCall)
	}
	if c, exists := g.calls[key]; exists {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.ok, c.err
	}
	c := &singleflightCall{}
	c.wg.Add(1)
	g.calls[key] = c
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
		c.wg.Done()
	}()

	c.val, c.ok, c.err = fn()
	return c.val, c.ok, c.err
}

var ingressPolicyFlight policySingleflight

func fnv1aShardIndex(s string, mask uint32) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	var h uint32 = offset32
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= prime32
	}
	return h & mask
}

// Keep fnv import referenced if needed elsewhere; drop unused check cleanly.
var _ = fnv.New32a

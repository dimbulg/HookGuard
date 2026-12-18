package fastedge

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	defaultMaxBodyBytes     = 2 * 1024 * 1024 // 2 MiB
	defaultMaxHeaderBytes   = 64 * 1024       // 64 KiB
	defaultMaxHeaders       = 128
	defaultMaxPipelineBatch = 128
	defaultReadBufSize      = 128 * 1024
	defaultWriteBufSize     = 128 * 1024
	defaultReadTimeout      = 30 * time.Second
	defaultWriteTimeout     = 15 * time.Second
)

// Header is a zero-allocation key/value pair pointing into a per-connection arena.
type Header struct {
	Key []byte
	Val []byte
}

// Request represents a parsed HTTP/1.1 request backed by pooled per-connection
// buffers. Slices and unsafe string views are valid only for the duration of
// the BatchHandler invocation.
type Request struct {
	Method     []byte
	Path       []byte
	Query      []byte
	Headers    []Header
	Body       []byte
	RemoteAddr string
	CloseConn  bool
}

// IsMethod performs an exact byte comparison against an HTTP method literal.
func (r *Request) IsMethod(m string) bool {
	if len(r.Method) != len(m) {
		return false
	}
	for i := 0; i < len(m); i++ {
		if r.Method[i] != m[i] {
			return false
		}
	}
	return true
}

// HeaderBytes returns the first matching header value (case-insensitive ASCII)
// with zero allocations.
func (r *Request) HeaderBytes(name string) []byte {
	n := len(name)
	for i := range r.Headers {
		k := r.Headers[i].Key
		if len(k) == n && equalFoldASCII(k, name) {
			return r.Headers[i].Val
		}
	}
	return nil
}

// HeaderString returns a zero-allocation string view of the first matching
// header value. The returned string must NOT be retained beyond BatchHandler.
func (r *Request) HeaderString(name string) string {
	b := r.HeaderBytes(name)
	if len(b) == 0 {
		return ""
	}
	return unsafeBytesToString(b)
}

// PathString returns a zero-allocation string view of Request.Path valid only
// for the duration of BatchHandler.
func (r *Request) PathString() string {
	if len(r.Path) == 0 {
		return ""
	}
	return unsafeBytesToString(r.Path)
}

// CloneHeaders allocates a standard http.Header copy for downstream forwarding
// or durable storage.
func (r *Request) CloneHeaders() http.Header {
	h := make(http.Header, len(r.Headers))
	for i := range r.Headers {
		k := textproto.CanonicalMIMEHeaderKey(string(r.Headers[i].Key))
		h[k] = append(h[k], string(r.Headers[i].Val))
	}
	return h
}

// Response describes an HTTP/1.1 response written by Server without per-request
// heap allocations.
type Response struct {
	Status      int
	ContentType string
	Body        []byte
	InlineBuf   [256]byte
	InlineLen   int
	CloseConn   bool
}

// Reset clears a Response slot for reuse in the next pipeline batch.
func (r *Response) Reset() {
	r.Status = 0
	r.ContentType = ""
	r.Body = nil
	r.InlineLen = 0
	r.CloseConn = false
}

// SetStatic sets status and a static/shared JSON body without copying.
func (r *Response) SetStatic(status int, body []byte) {
	r.Status = status
	r.Body = body
	r.InlineLen = 0
}

// SetInlineJSON copies a short dynamic JSON response into InlineBuf (0 allocs).
func (r *Response) SetInlineJSON(status int, b []byte) {
	r.Status = status
	if len(b) <= len(r.InlineBuf) {
		r.InlineLen = copy(r.InlineBuf[:], b)
		r.Body = nil
	} else {
		r.Body = b
		r.InlineLen = 0
	}
}

// BatchHandler handles one or more pipelined HTTP/1.1 requests parsed from a
// single TCP connection. For every reqs[i], the handler populates resps[i].
type BatchHandler func(reqs []Request, resps []Response)

// ServerConfig configures a zero-allocation HTTP/1.1 edge server.
type ServerConfig struct {
	MaxBodyBytes     int64
	MaxHeaderBytes   int
	MaxHeaders       int
	MaxPipelineBatch int
	ReadTimeout      time.Duration
	WriteTimeout     time.Duration
	Handler          BatchHandler
}

// Server is a pure-stdlib, zero-allocation HTTP/1.1 fast-path edge server with
// keep-alive, HTTP/1.1 pipelining, Expect: 100-continue, and chunked encoding.
type Server struct {
	cfg      ServerConfig
	mu       sync.Mutex
	listener net.Listener
	conns    map[net.Conn]struct{}
	closed   atomic.Bool
	wg       sync.WaitGroup
	ctxPool  sync.Pool

	activeConns   atomic.Int64
	totalRequests atomic.Int64
}

type connState struct {
	br        *bufio.Reader
	bw        *bufio.Writer
	hdrArena  []byte
	bodyArena []byte
	hdrSlice  []Header
	reqs      []Request
	resps     []Response
	numBuf    [32]byte
}

// NewServer creates a configured fast-path HTTP/1.1 Server.
func NewServer(cfg ServerConfig) *Server {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.MaxHeaderBytes <= 0 {
		cfg.MaxHeaderBytes = defaultMaxHeaderBytes
	}
	if cfg.MaxHeaders <= 0 {
		cfg.MaxHeaders = defaultMaxHeaders
	}
	if cfg.MaxPipelineBatch <= 0 {
		cfg.MaxPipelineBatch = defaultMaxPipelineBatch
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = defaultReadTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = defaultWriteTimeout
	}
	if cfg.Handler == nil {
		cfg.Handler = func(reqs []Request, resps []Response) {
			for i := range resps {
				resps[i].SetStatic(http.StatusNotFound, bodyNotFound)
			}
		}
	}

	s := &Server{
		cfg:   cfg,
		conns: make(map[net.Conn]struct{}),
	}
	maxBatch := cfg.MaxPipelineBatch
	s.ctxPool.New = func() any {
		return &connState{
			br:        bufio.NewReaderSize(nil, defaultReadBufSize),
			bw:        bufio.NewWriterSize(nil, defaultWriteBufSize),
			hdrArena:  make([]byte, 0, 32*1024),
			bodyArena: make([]byte, 0, 128*1024),
			hdrSlice:  make([]Header, 0, 256),
			reqs:      make([]Request, maxBatch),
			resps:     make([]Response, maxBatch),
		}
	}
	return s
}

// ListenAndServe opens a TCP listener on addr and serves HTTP/1.1 connections.
func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts connections on ln until Close() is called.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = ln.Close()
		return net.ErrClosed
	}
	s.listener = ln
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
		}
		if !s.trackConn(conn) {
			_ = conn.Close()
			return nil
		}
		s.wg.Add(1)
		go s.serveConn(conn)
	}
}

// Close stops accepting new connections, closes active sockets, and waits for
// connection goroutines to exit cleanly.
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	s.mu.Lock()
	ln := s.listener
	s.listener = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.SetDeadline(time.Now())
		_ = c.Close()
	}
	s.wg.Wait()
	return err
}

// ActiveConns returns the current number of open client TCP connections.
func (s *Server) ActiveConns() int64 {
	return s.activeConns.Load()
}

// TotalRequests returns the cumulative number of parsed HTTP/1.1 requests.
func (s *Server) TotalRequests() int64 {
	return s.totalRequests.Load()
}

func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return false
	}
	s.conns[c] = struct{}{}
	s.activeConns.Add(1)
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	if _, ok := s.conns[c]; ok {
		delete(s.conns, c)
		s.activeConns.Add(-1)
	}
	s.mu.Unlock()
}

func (s *Server) serveConn(conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.untrackConn(conn)
		_ = conn.Close()
	}()

	cs := s.ctxPool.Get().(*connState)
	cs.br.Reset(conn)
	cs.bw.Reset(conn)
	defer func() {
		// Release references to connection and oversized buffers before returning to pool.
		cs.br.Reset(nil)
		cs.bw.Reset(nil)
		if cap(cs.hdrArena) > 256*1024 {
			cs.hdrArena = make([]byte, 0, 32*1024)
		}
		if cap(cs.bodyArena) > 4*1024*1024 {
			cs.bodyArena = make([]byte, 0, 128*1024)
		}
		if cap(cs.hdrSlice) > 2048 {
			cs.hdrSlice = make([]Header, 0, 256)
		}
		s.ctxPool.Put(cs)
	}()

	remoteAddr := conn.RemoteAddr().String()
	maxBatch := s.cfg.MaxPipelineBatch
	var lastDeadlineSec int64

	for {
		// Refresh read deadline at most once per second to avoid per-request timer overhead.
		if cs.br.Buffered() == 0 {
			now := time.Now()
			if sec := now.Unix(); sec != lastDeadlineSec {
				_ = conn.SetReadDeadline(now.Add(s.cfg.ReadTimeout))
				lastDeadlineSec = sec
			}
		}

		cs.hdrArena = cs.hdrArena[:0]
		cs.bodyArena = cs.bodyArena[:0]
		cs.hdrSlice = cs.hdrSlice[:0]

		batchLen := 0
		connShouldClose := false

		for batchLen < maxBatch {
			statusErr, parseErr := s.parseNextRequest(cs, &cs.reqs[batchLen], remoteAddr)
			if parseErr != nil {
				if statusErr != 0 {
					// Flush any already-parsed requests in the batch before sending protocol error.
					if batchLen > 0 {
						s.dispatchAndWrite(cs, batchLen, false)
					}
					writeErrorAndFlush(cs.bw, statusErr, &cs.numBuf)
				} else if batchLen > 0 {
					s.dispatchAndWrite(cs, batchLen, true)
				}
				return
			}
			cs.resps[batchLen].Reset()
			if cs.reqs[batchLen].CloseConn {
				connShouldClose = true
				batchLen++
				break
			}
			batchLen++
			// Only continue batching if pipelined bytes are already sitting in bufio.Reader.
			if cs.br.Buffered() == 0 {
				break
			}
		}

		if batchLen == 0 {
			return
		}
		s.totalRequests.Add(int64(batchLen))
		if !s.dispatchAndWrite(cs, batchLen, connShouldClose) || connShouldClose {
			return
		}
	}
}

func (s *Server) dispatchAndWrite(cs *connState, batchLen int, forceClose bool) bool {
	reqs := cs.reqs[:batchLen]
	resps := cs.resps[:batchLen]
	s.cfg.Handler(reqs, resps)

	for i := 0; i < batchLen; i++ {
		closeAfter := forceClose || reqs[i].CloseConn || resps[i].CloseConn
		if err := writeResponse(cs.bw, &resps[i], closeAfter, &cs.numBuf); err != nil {
			return false
		}
		if closeAfter {
			_ = cs.bw.Flush()
			return false
		}
	}
	return cs.bw.Flush() == nil
}

func (s *Server) parseNextRequest(cs *connState, req *Request, remoteAddr string) (int, error) {
	line, err := readCRLFLine(cs.br, s.cfg.MaxHeaderBytes)
	if err != nil {
		if errors.Is(err, errLineTooLong) {
			return http.StatusRequestHeaderFieldsTooLarge, err
		}
		return 0, err
	}
	// RFC 9112 §2.2: ignore at most one leading empty line between keep-alive requests.
	if len(line) == 0 {
		line, err = readCRLFLine(cs.br, s.cfg.MaxHeaderBytes)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				return http.StatusRequestHeaderFieldsTooLarge, err
			}
			return 0, err
		}
	}

	// Copy request line into per-connection arena so slices remain valid across pipelined reads.
	lineStart := len(cs.hdrArena)
	cs.hdrArena = append(cs.hdrArena, line...)
	rl := cs.hdrArena[lineStart:]

	sp1 := bytes.IndexByte(rl, ' ')
	if sp1 <= 0 {
		return http.StatusBadRequest, errBadRequest
	}
	rest := rl[sp1+1:]
	sp2 := bytes.IndexByte(rest, ' ')
	if sp2 <= 0 {
		return http.StatusBadRequest, errBadRequest
	}
	method := rl[:sp1]
	target := rest[:sp2]
	proto := rest[sp2+1:]
	if len(proto) < 8 || !bytes.HasPrefix(proto, protoPrefixHTTP) {
		return http.StatusBadRequest, errBadRequest
	}
	isHTTP10 := proto[len(proto)-1] == '0' && proto[len(proto)-3] == '1'

	var path, query []byte
	if qIdx := bytes.IndexByte(target, '?'); qIdx >= 0 {
		path = target[:qIdx]
		query = target[qIdx+1:]
	} else {
		path = target
	}

	hdrStart := len(cs.hdrSlice)
	headerBytes := len(rl)
	contentLength := int64(0)
	hasContentLength := false
	isChunked := false
	expectContinue := false
	closeConn := isHTTP10

	for {
		hline, hErr := readCRLFLine(cs.br, s.cfg.MaxHeaderBytes)
		if hErr != nil {
			if errors.Is(hErr, errLineTooLong) {
				return http.StatusRequestHeaderFieldsTooLarge, hErr
			}
			return http.StatusBadRequest, hErr
		}
		if len(hline) == 0 {
			break
		}
		headerBytes += len(hline) + 2
		if headerBytes > s.cfg.MaxHeaderBytes || (len(cs.hdrSlice)-hdrStart) >= s.cfg.MaxHeaders {
			return http.StatusRequestHeaderFieldsTooLarge, errHeaderTooLarge
		}

		colon := bytes.IndexByte(hline, ':')
		if colon <= 0 {
			return http.StatusBadRequest, errBadRequest
		}

		// Copy raw header line into arena and slice key/value cleanly.
		hs := len(cs.hdrArena)
		cs.hdrArena = append(cs.hdrArena, hline...)
		hl := cs.hdrArena[hs:]

		key := trimSpaceBytes(hl[:colon])
		val := trimSpaceBytes(hl[colon+1:])
		cs.hdrSlice = append(cs.hdrSlice, Header{Key: key, Val: val})

		switch len(key) {
		case 6: // Expect
			if equalFoldASCII(key, "Expect") && equalFoldASCII(val, "100-continue") {
				expectContinue = true
			}
		case 10: // Connection
			if equalFoldASCII(key, "Connection") {
				if containsFoldASCII(val, "close") {
					closeConn = true
				} else if containsFoldASCII(val, "keep-alive") {
					closeConn = false
				}
			}
		case 14: // Content-Length
			if equalFoldASCII(key, "Content-Length") {
				cl, ok := parseUint64ASCII(val)
				if !ok {
					return http.StatusBadRequest, errBadRequest
				}
				contentLength = int64(cl)
				hasContentLength = true
			}
		case 17: // Transfer-Encoding
			if equalFoldASCII(key, "Transfer-Encoding") && containsFoldASCII(val, "chunked") {
				isChunked = true
			}
		}
	}

	if hasContentLength && contentLength > s.cfg.MaxBodyBytes {
		return http.StatusRequestEntityTooLarge, errBodyTooLarge
	}

	if expectContinue && (contentLength > 0 || isChunked) {
		_, _ = cs.bw.Write(resp100Continue)
		_ = cs.bw.Flush()
	}

	bodyStart := len(cs.bodyArena)
	if isChunked {
		if err := readChunkedBody(cs.br, &cs.bodyArena, s.cfg.MaxBodyBytes); err != nil {
			if errors.Is(err, errBodyTooLarge) {
				return http.StatusRequestEntityTooLarge, err
			}
			return http.StatusBadRequest, err
		}
	} else if contentLength > 0 {
		need := bodyStart + int(contentLength)
		if cap(cs.bodyArena) < need {
			grown := make([]byte, need, maxInt(need, cap(cs.bodyArena)*2))
			copy(grown, cs.bodyArena)
			cs.bodyArena = grown
		} else {
			cs.bodyArena = cs.bodyArena[:need]
		}
		if _, err := io.ReadFull(cs.br, cs.bodyArena[bodyStart:need]); err != nil {
			return http.StatusBadRequest, err
		}
	}

	req.Method = method
	req.Path = path
	req.Query = query
	req.Headers = cs.hdrSlice[hdrStart:]
	req.Body = cs.bodyArena[bodyStart:]
	req.RemoteAddr = remoteAddr
	req.CloseConn = closeConn
	return 0, nil
}

func readCRLFLine(br *bufio.Reader, maxLen int) ([]byte, error) {
	line, isPrefix, err := br.ReadLine()
	if err != nil {
		return nil, err
	}
	if !isPrefix {
		return line, nil
	}
	// Slow path for lines longer than bufio buffer (rare).
	buf := make([]byte, len(line), len(line)*2)
	copy(buf, line)
	for isPrefix {
		part, more, rErr := br.ReadLine()
		if rErr != nil {
			return nil, rErr
		}
		if len(buf)+len(part) > maxLen {
			return nil, errLineTooLong
		}
		buf = append(buf, part...)
		isPrefix = more
	}
	return buf, nil
}

func readChunkedBody(br *bufio.Reader, dst *[]byte, maxBody int64) error {
	var total int64
	for {
		line, err := readCRLFLine(br, 1024)
		if err != nil {
			return err
		}
		if semi := bytes.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		line = trimSpaceBytes(line)
		chunkSize, ok := parseHexUint64(line)
		if !ok {
			return errBadRequest
		}
		if chunkSize == 0 {
			// Drain optional trailing headers until blank line.
			for {
				tline, tErr := readCRLFLine(br, 4096)
				if tErr != nil {
					return tErr
				}
				if len(tline) == 0 {
					return nil
				}
			}
		}
		total += int64(chunkSize)
		if total > maxBody {
			return errBodyTooLarge
		}
		start := len(*dst)
		need := start + int(chunkSize)
		if cap(*dst) < need {
			grown := make([]byte, need, maxInt(need, cap(*dst)*2))
			copy(grown, *dst)
			*dst = grown
		} else {
			*dst = (*dst)[:need]
		}
		if _, err := io.ReadFull(br, (*dst)[start:need]); err != nil {
			return err
		}
		// Trailing \r\n after chunk data.
		var crlf [2]byte
		if _, err := io.ReadFull(br, crlf[:]); err != nil {
			return err
		}
		if crlf[0] != '\r' || crlf[1] != '\n' {
			return errBadRequest
		}
	}
}

var (
	errBadRequest     = errors.New("fastedge: bad request")
	errLineTooLong    = errors.New("fastedge: line too long")
	errHeaderTooLarge = errors.New("fastedge: headers too large")
	errBodyTooLarge   = errors.New("fastedge: body too large")

	protoPrefixHTTP = []byte("HTTP/1.")
	resp100Continue = []byte("HTTP/1.1 100 Continue\r\n\r\n")

	statusLine200 = []byte("HTTP/1.1 200 OK\r\n")
	statusLine202 = []byte("HTTP/1.1 202 Accepted\r\n")
	statusLine204 = []byte("HTTP/1.1 204 No Content\r\n")
	statusLine400 = []byte("HTTP/1.1 400 Bad Request\r\n")
	statusLine401 = []byte("HTTP/1.1 401 Unauthorized\r\n")
	statusLine403 = []byte("HTTP/1.1 403 Forbidden\r\n")
	statusLine404 = []byte("HTTP/1.1 404 Not Found\r\n")
	statusLine405 = []byte("HTTP/1.1 405 Method Not Allowed\r\n")
	statusLine413 = []byte("HTTP/1.1 413 Payload Too Large\r\n")
	statusLine429 = []byte("HTTP/1.1 429 Too Many Requests\r\n")
	statusLine431 = []byte("HTTP/1.1 431 Request Header Fields Too Large\r\n")
	statusLine500 = []byte("HTTP/1.1 500 Internal Server Error\r\n")
	statusLine503 = []byte("HTTP/1.1 503 Service Unavailable\r\n")

	hdrCTJSONPrefix   = []byte("Content-Type: application/json\r\nContent-Length: ")
	hdrCTCustomPrefix = []byte("Content-Type: ")
	hdrCLMid          = []byte("\r\nContent-Length: ")
	hdrConnKeepAlive  = []byte("\r\nConnection: keep-alive\r\n\r\n")
	hdrConnClose      = []byte("\r\nConnection: close\r\n\r\n")

	bodyNotFound = []byte(`{"error":"not_found"}`)
	bodyBadReq   = []byte(`{"error":"bad_request"}`)
	bodyTooLarge = []byte(`{"error":"payload_too_large"}`)
	bodyHdrLarge = []byte(`{"error":"request_headers_too_large"}`)
)

func statusLineBytes(code int) []byte {
	switch code {
	case http.StatusOK:
		return statusLine200
	case http.StatusAccepted:
		return statusLine202
	case http.StatusNoContent:
		return statusLine204
	case http.StatusBadRequest:
		return statusLine400
	case http.StatusUnauthorized:
		return statusLine401
	case http.StatusForbidden:
		return statusLine403
	case http.StatusNotFound:
		return statusLine404
	case http.StatusMethodNotAllowed:
		return statusLine405
	case http.StatusRequestEntityTooLarge:
		return statusLine413
	case http.StatusTooManyRequests:
		return statusLine429
	case http.StatusRequestHeaderFieldsTooLarge:
		return statusLine431
	case http.StatusServiceUnavailable:
		return statusLine503
	default:
		return statusLine500
	}
}

func writeResponse(bw *bufio.Writer, resp *Response, closeConn bool, numBuf *[32]byte) error {
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	var body []byte
	if resp.InlineLen > 0 {
		body = resp.InlineBuf[:resp.InlineLen]
	} else {
		body = resp.Body
	}

	if _, err := bw.Write(statusLineBytes(status)); err != nil {
		return err
	}
	if resp.ContentType == "" || resp.ContentType == "application/json" {
		if _, err := bw.Write(hdrCTJSONPrefix); err != nil {
			return err
		}
	} else {
		if _, err := bw.Write(hdrCTCustomPrefix); err != nil {
			return err
		}
		if _, err := bw.WriteString(resp.ContentType); err != nil {
			return err
		}
		if _, err := bw.Write(hdrCLMid); err != nil {
			return err
		}
	}
	clBytes := strconv.AppendInt(numBuf[:0], int64(len(body)), 10)
	if _, err := bw.Write(clBytes); err != nil {
		return err
	}
	if closeConn {
		if _, err := bw.Write(hdrConnClose); err != nil {
			return err
		}
	} else {
		if _, err := bw.Write(hdrConnKeepAlive); err != nil {
			return err
		}
	}
	if len(body) > 0 {
		if _, err := bw.Write(body); err != nil {
			return err
		}
	}
	return nil
}

func writeErrorAndFlush(bw *bufio.Writer, status int, numBuf *[32]byte) {
	var body []byte
	switch status {
	case http.StatusRequestEntityTooLarge:
		body = bodyTooLarge
	case http.StatusRequestHeaderFieldsTooLarge:
		body = bodyHdrLarge
	default:
		body = bodyBadReq
	}
	resp := Response{Status: status, Body: body, CloseConn: true}
	_ = writeResponse(bw, &resp, true, numBuf)
	_ = bw.Flush()
}

func trimSpaceBytes(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t') {
		end--
	}
	return b[start:end]
}

func equalFoldASCII(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c1 := b[i]
		c2 := s[i]
		if c1 == c2 {
			continue
		}
		if c1 >= 'A' && c1 <= 'Z' {
			c1 += 'a' - 'A'
		}
		if c2 >= 'A' && c2 <= 'Z' {
			c2 += 'a' - 'A'
		}
		if c1 != c2 {
			return false
		}
	}
	return true
}

func containsFoldASCII(haystack []byte, needle string) bool {
	n := len(needle)
	if n == 0 || len(haystack) < n {
		return false
	}
	for i := 0; i <= len(haystack)-n; i++ {
		if equalFoldASCII(haystack[i:i+n], needle) {
			return true
		}
	}
	return false
}

func parseUint64ASCII(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 20 {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
	}
	return v, true
}

func parseHexUint64(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 16 {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(b); i++ {
		c := b[i]
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		v = (v << 4) | uint64(d)
	}
	return v, true
}

func unsafeBytesToString(b []byte) string {
	return unsafe.String(unsafe.SliceData(b), len(b))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

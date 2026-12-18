package fastedge

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"time"
)

// BuildWireRequest serializes an HTTP/1.1 keep-alive request into a reusable
// wire byte slice suitable for high-throughput benchmarking and load testing.
func BuildWireRequest(method, path, host string, headers http.Header, body []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(256 + len(body))
	buf.WriteString(method)
	buf.WriteByte(' ')
	buf.WriteString(path)
	buf.WriteString(" HTTP/1.1\r\nHost: ")
	buf.WriteString(host)
	buf.WriteString("\r\nConnection: keep-alive\r\n")

	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if equalFoldASCII([]byte(k), "Host") || equalFoldASCII([]byte(k), "Content-Length") || equalFoldASCII([]byte(k), "Connection") {
			continue
		}
		for _, v := range headers[k] {
			buf.WriteString(k)
			buf.WriteString(": ")
			buf.WriteString(v)
			buf.WriteString("\r\n")
		}
	}
	buf.WriteString("Content-Length: ")
	buf.WriteString(strconv.Itoa(len(body)))
	buf.WriteString("\r\n\r\n")
	buf.Write(body)
	return buf.Bytes()
}

// PipeConn is a zero-allocation pipelined HTTP/1.1 client connection built
// directly on net.TCPConn for accurate high-RPS edge benchmarking.
type PipeConn struct {
	conn    net.Conn
	br      *bufio.Reader
	bw      *bufio.Writer
	discard [4096]byte
}

// DialPipe opens a TCP keep-alive connection with TCP_NODELAY enabled.
func DialPipe(addr string, timeout time.Duration) (*PipeConn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	return &PipeConn{
		conn: conn,
		br:   bufio.NewReaderSize(conn, defaultReadBufSize),
		bw:   bufio.NewWriterSize(conn, defaultWriteBufSize),
	}, nil
}

// Close closes the underlying TCP socket.
func (c *PipeConn) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// DoPipeline writes count copies of wireReq in a single flushed TCP burst and
// parses all count HTTP/1.1 responses, returning counts of 2xx and non-2xx
// statuses without per-request heap allocations.
func (c *PipeConn) DoPipeline(wireReq []byte, count int) (ok2xx int, non2xx int, err error) {
	if count <= 0 {
		return 0, 0, nil
	}
	for i := 0; i < count; i++ {
		if _, err = c.bw.Write(wireReq); err != nil {
			return ok2xx, non2xx, err
		}
	}
	if err = c.bw.Flush(); err != nil {
		return ok2xx, non2xx, err
	}
	for i := 0; i < count; i++ {
		code, rErr := c.readStatusAndDrain()
		if rErr != nil {
			return ok2xx, non2xx, rErr
		}
		if code >= 200 && code < 300 {
			ok2xx++
		} else {
			non2xx++
		}
	}
	return ok2xx, non2xx, nil
}

// DoOne sends a single wire request and returns the parsed HTTP status code.
func (c *PipeConn) DoOne(wireReq []byte) (int, error) {
	if _, err := c.bw.Write(wireReq); err != nil {
		return 0, err
	}
	if err := c.bw.Flush(); err != nil {
		return 0, err
	}
	return c.readStatusAndDrain()
}

// DoRaw writes raw bytes (containing count concatenated HTTP/1.1 requests) in
// a single write+flush and parses all count responses.
func (c *PipeConn) DoRaw(rawBurst []byte, count int) (ok2xx int, non2xx int, err error) {
	if count <= 0 {
		return 0, 0, nil
	}
	if _, err = c.bw.Write(rawBurst); err != nil {
		return 0, 0, err
	}
	if err = c.bw.Flush(); err != nil {
		return 0, 0, err
	}
	for i := 0; i < count; i++ {
		code, rErr := c.readStatusAndDrain()
		if rErr != nil {
			return ok2xx, non2xx, rErr
		}
		if code >= 200 && code < 300 {
			ok2xx++
		} else {
			non2xx++
		}
	}
	return ok2xx, non2xx, nil
}

func (c *PipeConn) readStatusAndDrain() (int, error) {
	line, err := readCRLFLine(c.br, 8192)
	if err != nil {
		return 0, err
	}
	// Expect "HTTP/1.1 202 Accepted"
	if len(line) < 12 || !bytes.HasPrefix(line, protoPrefixHTTP) {
		return 0, errors.New("fastedge client: malformed HTTP status line")
	}
	code := int(line[9]-'0')*100 + int(line[10]-'0')*10 + int(line[11]-'0')
	if code < 100 || code > 599 {
		return 0, errors.New("fastedge client: invalid status code")
	}

	var contentLength int64
	isChunked := false
	for {
		hline, hErr := readCRLFLine(c.br, 8192)
		if hErr != nil {
			return code, hErr
		}
		if len(hline) == 0 {
			break
		}
		colon := bytes.IndexByte(hline, ':')
		if colon <= 0 {
			continue
		}
		key := trimSpaceBytes(hline[:colon])
		val := trimSpaceBytes(hline[colon+1:])
		if len(key) == 14 && equalFoldASCII(key, "Content-Length") {
			if cl, ok := parseUint64ASCII(val); ok {
				contentLength = int64(cl)
			}
		} else if len(key) == 17 && equalFoldASCII(key, "Transfer-Encoding") && containsFoldASCII(val, "chunked") {
			isChunked = true
		}
	}

	if isChunked {
		var tmp []byte
		if err := readChunkedBody(c.br, &tmp, defaultMaxBodyBytes); err != nil {
			return code, err
		}
		return code, nil
	}
	for contentLength > 0 {
		want := int64(len(c.discard))
		if contentLength < want {
			want = contentLength
		}
		n, rErr := io.ReadFull(c.br, c.discard[:want])
		contentLength -= int64(n)
		if rErr != nil {
			return code, rErr
		}
	}
	return code, nil
}

use memchr::memchr;
use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Token};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::server::{find_crlf, find_crlf_crlf, parse_usize_ascii, trim_bytes};

const FAST_202_ACCEPTED_KEEPALIVE: &[u8] =
    b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: keep-alive\r\n\r\n{\"status\":\"accepted\"}";

/// Serializes an HTTP/1.1 keep-alive request into a reusable wire buffer.
pub fn build_wire_request(
    method: &str,
    path: &str,
    host: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\nConnection: keep-alive\r\n");

    for (k, v) in headers {
        if k.eq_ignore_ascii_case("Host")
            || k.eq_ignore_ascii_case("Content-Length")
            || k.eq_ignore_ascii_case("Connection")
        {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Content-Length: ");
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
}

/// Zero-allocation pipelined HTTP/1.1 TCP client connection for benchmarking.
pub struct PipeConn {
    stream: TcpStream,
    buf: Vec<u8>,
    filled: usize,
}

impl PipeConn {
    pub fn connect(addr: &str, timeout: Duration) -> io::Result<Self> {
        let sock_addr: SocketAddr = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address"))?;
        let stream = TcpStream::connect_timeout(&sock_addr, timeout)?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        Ok(Self {
            stream,
            buf: vec![0u8; 128 * 1024],
            filled: 0,
        })
    }

    /// Sends one raw HTTP/1.1 request and returns its status code.
    pub fn do_one(&mut self, wire_req: &[u8]) -> io::Result<u16> {
        self.stream.write_all(wire_req)?;
        self.read_one_status()
    }

    /// Sends `count` concatenated pipelined HTTP/1.1 requests in one `write_all`
    /// and parses all `count` HTTP/1.1 responses in-place with zero allocations.
    pub fn do_raw(&mut self, burst: &[u8], count: usize) -> io::Result<(usize, usize)> {
        if count == 0 {
            return Ok((0, 0));
        }
        self.stream.write_all(burst)?;
        let mut ok2xx = 0usize;
        let mut non2xx = 0usize;
        let mut cursor = 0usize;

        for _ in 0..count {
            loop {
                if let Some((code, next_cursor)) = parse_response_in_place(&self.buf[..self.filled], cursor)? {
                    cursor = next_cursor;
                    if (200..300).contains(&code) {
                        ok2xx += 1;
                    } else {
                        non2xx += 1;
                    }
                    break;
                }
                if cursor > 0 {
                    self.buf.copy_within(cursor..self.filled, 0);
                    self.filled -= cursor;
                    cursor = 0;
                }
                if self.filled == self.buf.len() {
                    self.buf.resize(self.buf.len() * 2, 0);
                }
                let n = self.stream.read(&mut self.buf[self.filled..])?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading pipelined responses"));
                }
                self.filled += n;
            }
        }

        if cursor > 0 {
            if cursor < self.filled {
                self.buf.copy_within(cursor..self.filled, 0);
                self.filled -= cursor;
            } else {
                self.filled = 0;
            }
        }
        Ok((ok2xx, non2xx))
    }

    fn read_one_status(&mut self) -> io::Result<u16> {
        let mut cursor = 0usize;
        loop {
            if let Some((code, next)) = parse_response_in_place(&self.buf[..self.filled], cursor)? {
                if next < self.filled {
                    self.buf.copy_within(next..self.filled, 0);
                    self.filled -= next;
                } else {
                    self.filled = 0;
                }
                return Ok(code);
            }
            if cursor > 0 {
                self.buf.copy_within(cursor..self.filled, 0);
                self.filled -= cursor;
                cursor = 0;
            }
            if self.filled == self.buf.len() {
                self.buf.resize(self.buf.len() * 2, 0);
            }
            let n = self.stream.read(&mut self.buf[self.filled..])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading response"));
            }
            self.filled += n;
        }
    }
}

#[inline]
fn parse_response_in_place(buf: &[u8], pos: usize) -> io::Result<Option<(u16, usize)>> {
    let slice = &buf[pos..];
    if slice.len() >= FAST_202_ACCEPTED_KEEPALIVE.len()
        && &slice[..FAST_202_ACCEPTED_KEEPALIVE.len()] == FAST_202_ACCEPTED_KEEPALIVE
    {
        return Ok(Some((202, pos + FAST_202_ACCEPTED_KEEPALIVE.len())));
    }
    let Some(rel_hdr_end) = find_crlf_crlf(slice) else {
        return Ok(None);
    };
    let hdr_end = pos + rel_hdr_end;
    let body_start = hdr_end + 4;
    if slice.len() < 12 || !slice.starts_with(b"HTTP/1.") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP status line"));
    }
    let code = ((slice[9].wrapping_sub(b'0')) as u16) * 100
        + ((slice[10].wrapping_sub(b'0')) as u16) * 10
        + ((slice[11].wrapping_sub(b'0')) as u16);

    let Some(first_eol) = find_crlf(slice) else {
        return Ok(None);
    };
    let mut hpos = pos + first_eol + 2;
    let mut content_len = 0usize;
    while hpos < hdr_end {
        let Some(eol) = find_crlf(&buf[hpos..body_start]) else {
            break;
        };
        let line = &buf[hpos..hpos + eol];
        if let Some(colon) = memchr(b':', line) {
            let k = trim_bytes(&line[..colon]);
            if k.len() == 14 && k.eq_ignore_ascii_case(b"Content-Length") {
                if let Some(cl) = parse_usize_ascii(trim_bytes(&line[colon + 1..])) {
                    content_len = cl;
                }
            }
        }
        hpos += eol + 2;
    }

    let total_end = body_start + content_len;
    if total_end > buf.len() {
        return Ok(None);
    }
    Ok(Some((code, total_end)))
}

/// Aggregated statistics from a multi-reactor non-blocking TCP pipelined load test.
pub struct LoadStats {
    pub total_requests: i64,
    pub accepted_2xx: i64,
    pub errors: i64,
    pub elapsed: Duration,
    pub latency_samples_ns: Vec<u64>,
}

struct MioClientConn {
    stream: MioTcpStream,
    in_buf: Vec<u8>,
    filled: usize,
    write_pos: usize,
    pending_resps: usize,
    burst_start: Instant,
    writable_reg: bool,
    done: bool,
}

/// Runs a real TCP loopback/network pipelined HTTP/1.1 load test using a
/// thread-per-core `mio` (`kqueue`/`epoll`/`IOCP`) client pool so `concurrency`
/// simultaneous connections run with zero OS thread thrashing.
pub fn run_pipelined_load_mio(
    addr: &str,
    burst: Arc<Vec<u8>>,
    pipeline: usize,
    concurrency: usize,
    duration: Duration,
) -> Result<LoadStats, String> {
    let sock_addr: SocketAddr = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for {addr}"))?;

    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let worker_count = cpus.min(concurrency).max(1);

    // Pre-dial and warm up all TCP connections synchronously before the timer starts.
    let mut buckets: Vec<Vec<TcpStream>> = (0..worker_count).map(|_| Vec::new()).collect();
    for i in 0..concurrency {
        let mut pc = PipeConn::connect(addr, Duration::from_secs(5))
            .map_err(|e| format!("dial conn {i}: {e}"))?;
        let _ = pc.do_raw(&burst, pipeline);
        let stream = pc.stream;
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_nonblocking(true);
        buckets[i % worker_count].push(stream);
    }
    let _ = sock_addr;

    let stop = Arc::new(AtomicBool::new(false));
    let total_reqs = Arc::new(AtomicI64::new(0));
    let accepted_2xx = Arc::new(AtomicI64::new(0));
    let errors = Arc::new(AtomicI64::new(0));

    let stop_timer = Arc::clone(&stop);
    let timer_handle = thread::spawn(move || {
        thread::sleep(duration);
        stop_timer.store(true, Ordering::SeqCst);
    });

    let start = Instant::now();
    let mut handles = Vec::with_capacity(worker_count);
    for (w_idx, streams) in buckets.into_iter().enumerate() {
        let b = Arc::clone(&burst);
        let st = Arc::clone(&stop);
        let tr = Arc::clone(&total_reqs);
        let ok = Arc::clone(&accepted_2xx);
        let er = Arc::clone(&errors);
        handles.push(
            thread::Builder::new()
                .name(format!("hg-bench-cli-{w_idx}"))
                .spawn(move || run_client_reactor(streams, &b, pipeline, &st, &tr, &ok, &er))
                .map_err(|e| format!("spawn client reactor {w_idx}: {e}"))?,
        );
    }

    let mut merged: Vec<u64> = Vec::new();
    for h in handles {
        if let Ok(samples) = h.join() {
            merged.extend_from_slice(&samples);
        }
    }
    let elapsed = start.elapsed();
    let _ = timer_handle.join();

    Ok(LoadStats {
        total_requests: total_reqs.load(Ordering::Relaxed),
        accepted_2xx: accepted_2xx.load(Ordering::Relaxed),
        errors: errors.load(Ordering::Relaxed),
        elapsed,
        latency_samples_ns: merged,
    })
}

fn run_client_reactor(
    streams: Vec<TcpStream>,
    burst: &[u8],
    pipeline: usize,
    stop: &AtomicBool,
    total_reqs: &AtomicI64,
    accepted_2xx: &AtomicI64,
    errors: &AtomicI64,
) -> Vec<u64> {
    const MAX_SAMPLES: usize = 8192;
    let mut samples: Vec<u64> = Vec::with_capacity(MAX_SAMPLES);
    let mut sample_iters = 0usize;
    let mut l_total = 0i64;
    let mut l_ok = 0i64;
    let mut l_err = 0i64;

    let Ok(mut poll) = Poll::new() else {
        return samples;
    };
    let mut events = Events::with_capacity(128);
    let now = Instant::now();
    let mut conns: Vec<MioClientConn> = Vec::with_capacity(streams.len());

    for (idx, std_s) in streams.into_iter().enumerate() {
        let mio_s = MioTcpStream::from_std(std_s);
        let tok = Token(idx);
        let mut c = MioClientConn {
            stream: mio_s,
            in_buf: vec![0u8; 256 * 1024],
            filled: 0,
            write_pos: 0,
            pending_resps: pipeline,
            burst_start: now,
            writable_reg: false,
            done: false,
        };
        // Immediately kick off the first non-blocking burst write.
        let mut need_writable = false;
        while c.write_pos < burst.len() {
            match c.stream.write(&burst[c.write_pos..]) {
                Ok(0) => {
                    c.done = true;
                    break;
                }
                Ok(n) => c.write_pos += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    need_writable = true;
                    break;
                }
                Err(_) => {
                    c.done = true;
                    break;
                }
            }
        }
        let interest = if need_writable {
            c.writable_reg = true;
            Interest::READABLE | Interest::WRITABLE
        } else {
            Interest::READABLE
        };
        if !c.done && poll.registry().register(&mut c.stream, tok, interest).is_err() {
            c.done = true;
        }
        conns.push(c);
    }

    let mut alive = conns.iter().filter(|c| !c.done).count();
    let mut stop_seen_at: Option<Instant> = None;

    while alive > 0 {
        if stop.load(Ordering::Relaxed) {
            let since = *stop_seen_at.get_or_insert_with(Instant::now);
            if since.elapsed() > Duration::from_secs(2) {
                break;
            }
        }
        if poll
            .poll(&mut events, Some(Duration::from_millis(20)))
            .is_err()
        {
            continue;
        }

        for ev in events.iter() {
            let idx = ev.token().0;
            let c = &mut conns[idx];
            if c.done {
                continue;
            }
            let tok = Token(idx);

            if ev.is_writable() && c.write_pos < burst.len() {
                let mut failed = false;
                while c.write_pos < burst.len() {
                    match c.stream.write(&burst[c.write_pos..]) {
                        Ok(0) => {
                            failed = true;
                            break;
                        }
                        Ok(n) => c.write_pos += n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                if failed {
                    if !stop.load(Ordering::Relaxed) {
                        l_total += c.pending_resps as i64;
                        l_err += c.pending_resps as i64;
                    }
                    c.done = true;
                    alive -= 1;
                    let _ = poll.registry().deregister(&mut c.stream);
                    continue;
                }
                if c.write_pos == burst.len() && c.writable_reg {
                    let _ = poll
                        .registry()
                        .reregister(&mut c.stream, tok, Interest::READABLE);
                    c.writable_reg = false;
                }
            }

            if ev.is_readable() {
                let mut failed = false;
                'drain_conn: loop {
                    // Read all currently available bytes from socket.
                    loop {
                        if c.filled == c.in_buf.len() {
                            c.in_buf.resize(c.in_buf.len() * 2, 0);
                        }
                        match c.stream.read(&mut c.in_buf[c.filled..]) {
                            Ok(0) => {
                                failed = true;
                                break;
                            }
                            Ok(n) => c.filled += n,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        }
                    }

                    // Parse all complete HTTP/1.1 responses in-place.
                    let mut cursor = 0usize;
                    while c.pending_resps > 0 && cursor < c.filled {
                        match parse_response_in_place(&c.in_buf[..c.filled], cursor) {
                            Ok(Some((code, next))) => {
                                cursor = next;
                                c.pending_resps -= 1;
                                l_total += 1;
                                if (200..300).contains(&code) {
                                    l_ok += 1;
                                } else {
                                    l_err += 1;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        }
                    }
                    if cursor > 0 {
                        if cursor < c.filled {
                            c.in_buf.copy_within(cursor..c.filled, 0);
                            c.filled -= cursor;
                        } else {
                            c.filled = 0;
                        }
                    }

                    if failed {
                        if !stop.load(Ordering::Relaxed) && c.pending_resps > 0 {
                            l_total += c.pending_resps as i64;
                            l_err += c.pending_resps as i64;
                        }
                        c.done = true;
                        alive -= 1;
                        let _ = poll.registry().deregister(&mut c.stream);
                        break 'drain_conn;
                    }

                    if c.pending_resps == 0 {
                        let ns = c.burst_start.elapsed().as_nanos() as u64;
                        if samples.len() < MAX_SAMPLES {
                            samples.push(ns);
                        } else {
                            samples[sample_iters % MAX_SAMPLES] = ns;
                        }
                        sample_iters += 1;

                        if stop.load(Ordering::Relaxed) {
                            c.done = true;
                            alive -= 1;
                            let _ = poll.registry().deregister(&mut c.stream);
                            break 'drain_conn;
                        }

                        // Immediately issue next pipelined burst without returning to kqueue!
                        c.write_pos = 0;
                        c.pending_resps = pipeline;
                        c.burst_start = Instant::now();
                        let mut blocked = false;
                        while c.write_pos < burst.len() {
                            match c.stream.write(&burst[c.write_pos..]) {
                                Ok(0) => {
                                    failed = true;
                                    break;
                                }
                                Ok(n) => c.write_pos += n,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    blocked = true;
                                    break;
                                }
                                Err(_) => {
                                    failed = true;
                                    break;
                                }
                            }
                        }
                        if failed {
                            c.done = true;
                            alive -= 1;
                            let _ = poll.registry().deregister(&mut c.stream);
                            break 'drain_conn;
                        }
                        if blocked {
                            if !c.writable_reg {
                                let _ = poll.registry().reregister(
                                    &mut c.stream,
                                    tok,
                                    Interest::READABLE | Interest::WRITABLE,
                                );
                                c.writable_reg = true;
                            }
                            break 'drain_conn;
                        }
                        // If socket is loopback and write completed synchronously,
                        // return to poll so other connections on this reactor progress fairly.
                        break 'drain_conn;
                    }
                    break 'drain_conn;
                }
            }
        }
    }

    total_reqs.fetch_add(l_total, Ordering::Relaxed);
    accepted_2xx.fetch_add(l_ok, Ordering::Relaxed);
    errors.fetch_add(l_err, Ordering::Relaxed);
    samples
}

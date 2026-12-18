use memchr::{memchr, memmem};
use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Token, Waker};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const DEFAULT_MAX_BODY: usize = 2 * 1024 * 1024;
const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_HEADERS: usize = 128;
const DEFAULT_MAX_PIPELINE: usize = 128;
const IO_BUF_SIZE: usize = 256 * 1024;
const WAKE_TOKEN: Token = Token(0);
const FAST_202_ACCEPTED_KEEPALIVE: &[u8] =
    b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: keep-alive\r\n\r\n{\"status\":\"accepted\"}";

#[derive(Clone, Copy)]
pub struct HeaderSlice<'a> {
    pub key: &'a [u8],
    pub val: &'a [u8],
}

/// Zero-copy view of a parsed HTTP/1.1 request backed directly by the
/// connection's read buffer.
pub struct RequestView<'a> {
    pub method: &'a [u8],
    pub path: &'a [u8],
    pub query: &'a [u8],
    pub headers: &'a [HeaderSlice<'a>],
    pub body: &'a [u8],
    pub close_conn: bool,
}

impl<'a> RequestView<'a> {
    #[inline]
    pub fn is_method(&self, m: &[u8]) -> bool {
        self.method == m
    }

    #[inline]
    pub fn path_str(&self) -> &'a str {
        std::str::from_utf8(self.path).unwrap_or("")
    }

    #[inline]
    pub fn header_bytes(&self, name: &str) -> Option<&'a [u8]> {
        let nb = name.as_bytes();
        for h in self.headers {
            if h.key.len() == nb.len() && h.key.eq_ignore_ascii_case(nb) {
                return Some(h.val);
            }
        }
        None
    }

    #[inline]
    pub fn header_str(&self, name: &str) -> &'a str {
        self.header_bytes(name)
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    pub fn clone_headers_map(&self) -> BTreeMap<String, Vec<String>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for h in self.headers {
            let k = String::from_utf8_lossy(h.key).into_owned();
            let v = String::from_utf8_lossy(h.val).into_owned();
            out.entry(k).or_default().push(v);
        }
        out
    }
}

/// Zero-allocation HTTP/1.1 response slot populated by `BatchHandler`.
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub static_body: Option<&'static [u8]>,
    pub dynamic_body: Vec<u8>,
    pub inline_buf: [u8; 256],
    pub inline_len: usize,
    pub close_conn: bool,
    pub deferred: bool,
}

impl Default for Response {
    fn default() -> Self {
        Self::new()
    }
}

impl Response {
    pub const fn new() -> Self {
        Self {
            status: 200,
            content_type: "application/json",
            static_body: None,
            dynamic_body: Vec::new(),
            inline_buf: [0u8; 256],
            inline_len: 0,
            close_conn: false,
            deferred: false,
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.status = 200;
        self.content_type = "application/json";
        self.static_body = None;
        self.dynamic_body.clear();
        self.inline_len = 0;
        self.close_conn = false;
        self.deferred = false;
    }

    #[inline]
    pub fn clone_fast(&self) -> Self {
        let mut out = Self {
            status: self.status,
            content_type: self.content_type,
            static_body: self.static_body,
            dynamic_body: if self.dynamic_body.is_empty() {
                Vec::new()
            } else {
                self.dynamic_body.clone()
            },
            inline_buf: [0u8; 256],
            inline_len: self.inline_len,
            close_conn: self.close_conn,
            deferred: self.deferred,
        };
        if self.inline_len > 0 {
            out.inline_buf[..self.inline_len].copy_from_slice(&self.inline_buf[..self.inline_len]);
        }
        out
    }

    #[inline]
    pub fn set_static(&mut self, status: u16, body: &'static [u8]) {
        self.status = status;
        self.static_body = Some(body);
        self.inline_len = 0;
        self.dynamic_body.clear();
        self.deferred = false;
    }

    #[inline]
    pub fn set_deferred_static(&mut self, status: u16, body: &'static [u8]) {
        self.set_static(status, body);
        self.deferred = true;
    }

    #[inline]
    pub fn set_inline(&mut self, status: u16, body: &[u8]) {
        self.status = status;
        self.static_body = None;
        self.deferred = false;
        if body.len() <= self.inline_buf.len() {
            self.inline_buf[..body.len()].copy_from_slice(body);
            self.inline_len = body.len();
            self.dynamic_body.clear();
        } else {
            self.inline_len = 0;
            self.dynamic_body.clear();
            self.dynamic_body.extend_from_slice(body);
        }
    }

    #[inline]
    pub fn set_deferred_inline(&mut self, status: u16, body: &[u8]) {
        self.set_inline(status, body);
        self.deferred = true;
    }

    pub fn set_dynamic(&mut self, status: u16, content_type: &'static str, body: Vec<u8>) {
        self.status = status;
        self.content_type = content_type;
        self.static_body = None;
        self.inline_len = 0;
        self.dynamic_body = body;
        self.deferred = false;
    }

    #[inline]
    fn body_slice(&self) -> &[u8] {
        if let Some(s) = self.static_body {
            s
        } else if self.inline_len > 0 {
            &self.inline_buf[..self.inline_len]
        } else {
            &self.dynamic_body
        }
    }
}

/// Non-blocking durable commit token handed back to a `mio` reactor once a
/// background WAL `writev + sync_data()` completes. Zero bytes of any deferred
/// `202 Accepted` response are written to TCP until `complete(true)` fires.
pub struct CommitPermit {
    done_q: Arc<Mutex<Vec<(usize, bool)>>>,
    waker: Arc<Waker>,
    conns: Vec<usize>,
}

impl CommitPermit {
    pub fn complete(self, ok: bool) {
        {
            let mut q = self.done_q.lock().unwrap();
            for idx in self.conns {
                q.push((idx, ok));
            }
        }
        let _ = self.waker.wake();
    }
}

pub type BatchHandler = Arc<dyn Fn(&[RequestView<'_>], &mut [Response]) + Send + Sync + 'static>;
pub type AsyncBatchHandler = Arc<
    dyn Fn(&[RequestView<'_>], &mut [Response], &mut dyn FnMut() -> CommitPermit)
        + Send
        + Sync
        + 'static,
>;

#[derive(Clone)]
pub struct ServerConfig {
    pub max_body_bytes: usize,
    pub max_header_bytes: usize,
    pub max_headers: usize,
    pub max_pipeline_batch: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub reactors: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let cpus = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self {
            max_body_bytes: DEFAULT_MAX_BODY,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
            max_pipeline_batch: DEFAULT_MAX_PIPELINE,
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(15),
            reactors: cpus.clamp(1, 32),
        }
    }
}

pub struct ServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    wakers: Vec<Arc<Waker>>,
    total_requests: Arc<AtomicU64>,
    active_conns: Arc<AtomicU64>,
}

impl ServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::Relaxed)
    }

    pub fn active_conns(&self) -> u64 {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        for w in &self.wakers {
            let _ = w.wake();
        }
    }
}

pub struct Server {
    cfg: ServerConfig,
    handler: AsyncBatchHandler,
}

impl Server {
    pub fn new(cfg: ServerConfig, handler: BatchHandler) -> Self {
        let wrapped: AsyncBatchHandler = Arc::new(move |reqs, resps, _arm| {
            (handler)(reqs, resps);
        });
        Self {
            cfg,
            handler: wrapped,
        }
    }

    /// Creates a server with an async-commit batch handler that can defer
    /// `202 Accepted` replies until a background WAL `sync_data()` completes
    /// without blocking the `mio` reactor core.
    pub fn new_async(cfg: ServerConfig, handler: AsyncBatchHandler) -> Self {
        Self { cfg, handler }
    }

    /// Starts a Zero-GC thread-per-core `mio` (`kqueue`/`epoll`/`IOCP`) reactor
    /// pool with `SO_REUSEADDR`/`SO_REUSEPORT` and `TCP_NODELAY`.
    pub fn spawn(self, bind_addr: &str) -> io::Result<ServerHandle> {
        let addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        let _ = sock.set_reuse_address(true);
        #[cfg(unix)]
        let _ = sock.set_reuse_port(true);
        sock.bind(&addr.into())?;
        sock.listen(4096)?;
        let listener: TcpListener = sock.into();
        let local_addr = listener.local_addr()?;

        let reactor_count = self.cfg.reactors.max(1);
        let stop = Arc::new(AtomicBool::new(false));
        let total_requests = Arc::new(AtomicU64::new(0));
        let active_conns = Arc::new(AtomicU64::new(0));

        let mut queues = Vec::with_capacity(reactor_count);
        let mut wakers = Vec::with_capacity(reactor_count);

        for r_idx in 0..reactor_count {
            let poll = Poll::new()?;
            let waker = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN)?);
            let q = Arc::new(Mutex::new(VecDeque::<TcpStream>::new()));

            let r_q = Arc::clone(&q);
            let r_waker = Arc::clone(&waker);
            let r_stop = Arc::clone(&stop);
            let r_total = Arc::clone(&total_requests);
            let r_active = Arc::clone(&active_conns);
            let r_cfg = self.cfg.clone();
            let r_handler = Arc::clone(&self.handler);

            thread::Builder::new()
                .name(format!("hg-reactor-{r_idx}"))
                .spawn(move || {
                    run_reactor(
                        poll,
                        r_waker,
                        r_q,
                        r_cfg,
                        r_handler,
                        r_stop,
                        r_total,
                        r_active,
                    );
                })?;

            queues.push(q);
            wakers.push(waker);
        }

        let acc_stop = Arc::clone(&stop);
        let acc_wakers = wakers.clone();
        thread::Builder::new()
            .name("hg-edge-accept".into())
            .spawn(move || {
                let mut rr = 0usize;
                for incoming in listener.incoming() {
                    if acc_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(stream) = incoming else { continue };
                    if acc_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_nonblocking(true);
                    let idx = rr % queues.len();
                    rr = rr.wrapping_add(1);
                    queues[idx].lock().unwrap().push_back(stream);
                    let _ = acc_wakers[idx].wake();
                }
            })?;

        Ok(ServerHandle {
            addr: local_addr,
            stop,
            wakers,
            total_requests,
            active_conns,
        })
    }
}

struct ParsedSlot {
    method: Range<usize>,
    path: Range<usize>,
    query: Range<usize>,
    hdr_range: Range<usize>,
    body_in_chunk_arena: bool,
    body: Range<usize>,
    close_conn: bool,
}

enum ParseOutcome {
    Complete(usize),
    NeedMore,
    NeedMoreWithContinue(usize),
    Error(u16),
}

struct Conn {
    stream: MioTcpStream,
    in_buf: Vec<u8>,
    filled: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    chunk_arena: Vec<u8>,
    hdr_ranges: Vec<(Range<usize>, Range<usize>)>,
    slots: Vec<ParsedSlot>,
    cursor_consumed: usize,
    proto_err: Option<u16>,
    sent_continue_at: Option<usize>,
    closing: bool,
    writable_registered: bool,
    needs_more_read: bool,
    awaiting_commit: bool,
    deferred_resps: Vec<(Response, bool)>,
    deferred_proto_err: Option<u16>,
}

impl Conn {
    fn new(stream: MioTcpStream, max_batch: usize) -> Self {
        Self {
            stream,
            in_buf: vec![0u8; IO_BUF_SIZE],
            filled: 0,
            out_buf: Vec::with_capacity(IO_BUF_SIZE),
            out_pos: 0,
            chunk_arena: Vec::with_capacity(2048),
            hdr_ranges: Vec::with_capacity(512),
            slots: Vec::with_capacity(max_batch),
            cursor_consumed: 0,
            proto_err: None,
            sent_continue_at: None,
            closing: false,
            writable_registered: false,
            needs_more_read: false,
            awaiting_commit: false,
            deferred_resps: Vec::new(),
            deferred_proto_err: None,
        }
    }

    #[inline]
    fn flush_out(&mut self) -> io::Result<bool> {
        while self.out_pos < self.out_buf.len() {
            match self.stream.write(&self.out_buf[self.out_pos..]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "closed")),
                Ok(n) => self.out_pos += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Ok(true)
    }

    /// Reads all currently available non-blocking bytes from the socket and
    /// parses up to `max_batch` pipelined HTTP/1.1 requests in-place.
    /// Returns `false` if the peer cleanly closed with 0 pending bytes or errored.
    fn read_and_parse(&mut self, cfg: &ServerConfig, max_batch: usize) -> bool {
        self.slots.clear();
        self.hdr_ranges.clear();
        self.chunk_arena.clear();
        self.cursor_consumed = 0;
        self.proto_err = None;
        self.needs_more_read = false;

        if !self.closing {
            loop {
                if self.filled == self.in_buf.len() {
                    if self.in_buf.len() >= cfg.max_body_bytes + cfg.max_header_bytes + 4096 {
                        self.proto_err = Some(413);
                        break;
                    }
                    self.in_buf.resize(self.in_buf.len() * 2, 0);
                }
                match self.stream.read(&mut self.in_buf[self.filled..]) {
                    Ok(0) => {
                        if self.filled == 0 {
                            return false;
                        }
                        self.closing = true;
                        break;
                    }
                    Ok(n) => {
                        self.filled += n;
                        if self.filled >= IO_BUF_SIZE {
                            self.needs_more_read = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return false,
                }
            }
        }

        if self.proto_err.is_some() || self.filled == 0 {
            return !self.closing || self.proto_err.is_some();
        }

        let mut cursor = 0usize;
        while self.slots.len() < max_batch && cursor < self.filled {
            match parse_one_in_place(
                &self.in_buf[..self.filled],
                cursor,
                cfg,
                &mut self.hdr_ranges,
                &mut self.chunk_arena,
                &mut self.slots,
                self.sent_continue_at,
            ) {
                ParseOutcome::Complete(next_pos) => {
                    self.sent_continue_at = None;
                    let close = self.slots.last().map(|s| s.close_conn).unwrap_or(false);
                    cursor = next_pos;
                    if close {
                        break;
                    }
                }
                ParseOutcome::NeedMore => break,
                ParseOutcome::NeedMoreWithContinue(hdr_end) => {
                    self.out_buf
                        .extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                    self.sent_continue_at = Some(hdr_end);
                    break;
                }
                ParseOutcome::Error(code) => {
                    self.proto_err = Some(code);
                    break;
                }
            }
        }
        self.cursor_consumed = cursor;
        true
    }
}

fn run_reactor(
    mut poll: Poll,
    waker: Arc<Waker>,
    incoming: Arc<Mutex<VecDeque<TcpStream>>>,
    cfg: ServerConfig,
    handler: AsyncBatchHandler,
    stop: Arc<AtomicBool>,
    total_requests: Arc<AtomicU64>,
    active_conns: Arc<AtomicU64>,
) {
    let max_batch = cfg.max_pipeline_batch.max(1);
    let mut events = Events::with_capacity(256);
    // O(1) connection slab indexed by `token.0 - 1` (zero SipHash on kqueue/epoll events).
    let mut conns: Vec<Option<Conn>> = Vec::with_capacity(128);
    let mut free_slots: Vec<usize> = Vec::with_capacity(64);
    let mut resps: Vec<Response> = (0..max_batch * 8).map(|_| Response::new()).collect();
    let mut ready_idxs: Vec<usize> = Vec::with_capacity(128);
    let mut next_ready: Vec<usize> = Vec::with_capacity(128);
    let mut active_batch: Vec<(usize, usize, usize)> = Vec::with_capacity(128);
    let mut hdr_bases: Vec<usize> = Vec::with_capacity(128);
    let mut dead_idxs: Vec<usize> = Vec::with_capacity(32);
    let done_q: Arc<Mutex<Vec<(usize, bool)>>> = Arc::new(Mutex::new(Vec::with_capacity(128)));
    let mut local_done: Vec<(usize, bool)> = Vec::with_capacity(128);
    let mut local_reqs: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        if poll
            .poll(&mut events, Some(Duration::from_millis(100)))
            .is_err()
        {
            continue;
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }

        ready_idxs.clear();
        dead_idxs.clear();
        let mut woke = false;

        for ev in events.iter() {
            let tok = ev.token();
            if tok == WAKE_TOKEN {
                woke = true;
                continue;
            }
            let idx = tok.0.wrapping_sub(1);
            if idx >= conns.len() {
                continue;
            }
            if ev.is_writable() {
                if let Some(c) = conns[idx].as_mut() {
                    match c.flush_out() {
                        Ok(true) => {
                            if c.closing {
                                dead_idxs.push(idx);
                                continue;
                            }
                            if c.writable_registered {
                                let _ = poll.registry().reregister(
                                    &mut c.stream,
                                    tok,
                                    Interest::READABLE,
                                );
                                c.writable_registered = false;
                            }
                        }
                        Ok(false) => {}
                        Err(_) => {
                            dead_idxs.push(idx);
                            continue;
                        }
                    }
                }
            }
            if ev.is_readable() {
                if let Some(c) = conns[idx].as_ref() {
                    if !c.awaiting_commit {
                        ready_idxs.push(idx);
                    }
                }
            }
        }

        if woke {
            // 1. Drain completed async WAL commits and flush their 202/503 responses.
            {
                let mut dq = done_q.lock().unwrap();
                if !dq.is_empty() {
                    std::mem::swap(&mut local_done, &mut *dq);
                }
            }
            for (idx, ok) in local_done.drain(..) {
                let Some(c) = conns.get_mut(idx).and_then(|o| o.as_mut()) else {
                    continue;
                };
                if !c.awaiting_commit {
                    continue;
                }
                c.awaiting_commit = false;
                for (mut resp, req_close) in c.deferred_resps.drain(..) {
                    if resp.deferred && !ok {
                        resp.set_static(503, br#"{"error":"wal_durability_error"}"#);
                    }
                    let close_after = req_close || resp.close_conn;
                    write_response_bytes(&mut c.out_buf, &resp, close_after);
                    if close_after {
                        c.closing = true;
                        break;
                    }
                }
                if let Some(code) = c.deferred_proto_err.take() {
                    let mut err_resp = Response::new();
                    err_resp.set_static(code, error_body(code));
                    write_response_bytes(&mut c.out_buf, &err_resp, true);
                    c.closing = true;
                }
                let tok = Token(idx + 1);
                match c.flush_out() {
                    Ok(true) => {
                        if c.closing {
                            dead_idxs.push(idx);
                        } else {
                            if c.writable_registered {
                                let _ = poll.registry().reregister(
                                    &mut c.stream,
                                    tok,
                                    Interest::READABLE,
                                );
                                c.writable_registered = false;
                            }
                            // Re-check socket/buffer so edge-triggered arrivals during
                            // fsync are processed immediately without waiting for kqueue.
                            ready_idxs.push(idx);
                        }
                    }
                    Ok(false) => {
                        if !c.writable_registered {
                            let _ = poll.registry().reregister(
                                &mut c.stream,
                                tok,
                                Interest::READABLE | Interest::WRITABLE,
                            );
                            c.writable_registered = true;
                        }
                    }
                    Err(_) => {
                        dead_idxs.push(idx);
                    }
                }
            }

            // 2. Register any newly accepted TCP connections.
            let mut q = incoming.lock().unwrap();
            while let Some(std_stream) = q.pop_front() {
                let mut mio_stream = MioTcpStream::from_std(std_stream);
                let idx = if let Some(slot) = free_slots.pop() {
                    slot
                } else {
                    conns.push(None);
                    conns.len() - 1
                };
                let tok = Token(idx + 1);
                if poll
                    .registry()
                    .register(&mut mio_stream, tok, Interest::READABLE)
                    .is_ok()
                {
                    conns[idx] = Some(Conn::new(mio_stream, max_batch));
                    active_conns.fetch_add(1, Ordering::Relaxed);
                } else {
                    free_slots.push(idx);
                }
            }
        }

        // Cross-connection super-batch loop: reads & parses ALL ready connections on
        // this core simultaneously, invokes `handler` ONCE across the full core batch,
        // and either flushes immediately or parks deferred WAL commits without blocking!
        while !ready_idxs.is_empty() {
            active_batch.clear();
            next_ready.clear();
            let mut total_reqs = 0usize;
            let mut total_hdrs = 0usize;

            for &idx in &ready_idxs {
                let Some(c) = conns[idx].as_mut() else {
                    continue;
                };
                if c.awaiting_commit {
                    continue;
                }
                if !c.read_and_parse(&cfg, max_batch) {
                    dead_idxs.push(idx);
                    continue;
                }
                let n = c.slots.len();
                if n > 0 {
                    active_batch.push((idx, total_reqs, n));
                    total_reqs += n;
                    total_hdrs += c.hdr_ranges.len();
                } else if c.proto_err.is_some() || !c.out_buf.is_empty() {
                    active_batch.push((idx, total_reqs, 0));
                }
            }

            let mut was_deferred = false;
            if total_reqs > 0 {
                if resps.len() < total_reqs {
                    resps.resize_with(total_reqs, Response::new);
                }
                for r in &mut resps[..total_reqs] {
                    r.reset();
                }

                // Shared immutable borrow of `conns` lets us hand zero-copy slices
                // from ALL ready connections on this reactor into ONE handler call.
                // Zero-allocation L1 stack fast-path for small batches (P=1 keep-alive).
                let mut arm_fn = || -> CommitPermit {
                    was_deferred = true;
                    let mut cidxs = Vec::with_capacity(active_batch.len());
                    for &(idx, _off, n) in &active_batch {
                        if n > 0 {
                            cidxs.push(idx);
                        }
                    }
                    CommitPermit {
                        done_q: Arc::clone(&done_q),
                        waker: Arc::clone(&waker),
                        conns: cidxs,
                    }
                };
                if total_reqs <= 8 && total_hdrs <= 64 {
                    const EMPTY_HDR: HeaderSlice<'static> = HeaderSlice { key: b"", val: b"" };
                    const EMPTY_REQ: RequestView<'static> = RequestView {
                        method: b"",
                        path: b"",
                        query: b"",
                        headers: &[],
                        body: b"",
                        close_conn: false,
                    };
                    let mut hdr_stack = [EMPTY_HDR; 64];
                    let mut hdr_len = 0usize;
                    hdr_bases.clear();
                    for &(idx, _off, n) in &active_batch {
                        hdr_bases.push(hdr_len);
                        if n == 0 {
                            continue;
                        }
                        let c = conns[idx].as_ref().unwrap();
                        for (kr, vr) in &c.hdr_ranges {
                            hdr_stack[hdr_len] = HeaderSlice {
                                key: &c.in_buf[kr.clone()],
                                val: &c.in_buf[vr.clone()],
                            };
                            hdr_len += 1;
                        }
                    }
                    let mut req_stack = [EMPTY_REQ; 8];
                    let mut req_len = 0usize;
                    for (pos, &(idx, _off, n)) in active_batch.iter().enumerate() {
                        if n == 0 {
                            continue;
                        }
                        let c = conns[idx].as_ref().unwrap();
                        let hdr_base = hdr_bases[pos];
                        for slot in &c.slots {
                            let body = if slot.body_in_chunk_arena {
                                &c.chunk_arena[slot.body.clone()]
                            } else {
                                &c.in_buf[slot.body.clone()]
                            };
                            let hs = hdr_base + slot.hdr_range.start;
                            let he = hdr_base + slot.hdr_range.end;
                            req_stack[req_len] = RequestView {
                                method: &c.in_buf[slot.method.clone()],
                                path: &c.in_buf[slot.path.clone()],
                                query: &c.in_buf[slot.query.clone()],
                                headers: &hdr_stack[hs..he],
                                body,
                                close_conn: slot.close_conn,
                            };
                            req_len += 1;
                        }
                    }
                    (handler)(&req_stack[..req_len], &mut resps[..total_reqs], &mut arm_fn);
                } else {
                    let mut hdr_slices: Vec<HeaderSlice<'_>> = Vec::with_capacity(total_hdrs);
                    hdr_bases.clear();
                    for &(idx, _off, n) in &active_batch {
                        hdr_bases.push(hdr_slices.len());
                        if n == 0 {
                            continue;
                        }
                        let c = conns[idx].as_ref().unwrap();
                        for (kr, vr) in &c.hdr_ranges {
                            hdr_slices.push(HeaderSlice {
                                key: &c.in_buf[kr.clone()],
                                val: &c.in_buf[vr.clone()],
                            });
                        }
                    }
                    let mut req_views: Vec<RequestView<'_>> = Vec::with_capacity(total_reqs);
                    for (pos, &(idx, _off, n)) in active_batch.iter().enumerate() {
                        if n == 0 {
                            continue;
                        }
                        let c = conns[idx].as_ref().unwrap();
                        let hdr_base = hdr_bases[pos];
                        for slot in &c.slots {
                            let body = if slot.body_in_chunk_arena {
                                &c.chunk_arena[slot.body.clone()]
                            } else {
                                &c.in_buf[slot.body.clone()]
                            };
                            let hs = hdr_base + slot.hdr_range.start;
                            let he = hdr_base + slot.hdr_range.end;
                            req_views.push(RequestView {
                                method: &c.in_buf[slot.method.clone()],
                                path: &c.in_buf[slot.path.clone()],
                                query: &c.in_buf[slot.query.clone()],
                                headers: &hdr_slices[hs..he],
                                body,
                                close_conn: slot.close_conn,
                            });
                        }
                    }
                    (handler)(&req_views, &mut resps[..total_reqs], &mut arm_fn);
                    drop(req_views);
                    drop(hdr_slices);
                }
                local_reqs += total_reqs as u64;
                if local_reqs >= 256 {
                    total_requests.fetch_add(local_reqs, Ordering::Relaxed);
                    local_reqs = 0;
                }
            }

            // Phase 3: either park responses until WAL fsync finishes (non-blocking!),
            // or write & flush immediately on the fast path.
            for &(idx, off, n) in &active_batch {
                let Some(c) = conns[idx].as_mut() else {
                    continue;
                };
                let cursor = c.cursor_consumed;
                if cursor > 0 {
                    if cursor < c.filled {
                        c.in_buf.copy_within(cursor..c.filled, 0);
                        c.filled -= cursor;
                    } else {
                        c.filled = 0;
                    }
                    if let Some(at) = c.sent_continue_at {
                        c.sent_continue_at = Some(at.saturating_sub(cursor));
                    }
                }

                if was_deferred && n > 0 {
                    c.deferred_resps.clear();
                    c.deferred_resps.reserve(n);
                    for i in 0..n {
                        c.deferred_resps
                            .push((resps[off + i].clone_fast(), c.slots[i].close_conn));
                    }
                    c.deferred_proto_err = c.proto_err.take();
                    c.awaiting_commit = true;
                    continue;
                }

                for i in 0..n {
                    let close_after = c.slots[i].close_conn || resps[off + i].close_conn;
                    write_response_bytes(&mut c.out_buf, &resps[off + i], close_after);
                    if close_after {
                        c.closing = true;
                        break;
                    }
                }
                if let Some(code) = c.proto_err.take() {
                    let mut err_resp = Response::new();
                    err_resp.set_static(code, error_body(code));
                    write_response_bytes(&mut c.out_buf, &err_resp, true);
                    c.closing = true;
                }

                let tok = Token(idx + 1);
                match c.flush_out() {
                    Ok(true) => {
                        if c.closing {
                            dead_idxs.push(idx);
                            continue;
                        }
                        if c.writable_registered {
                            let _ =
                                poll.registry()
                                    .reregister(&mut c.stream, tok, Interest::READABLE);
                            c.writable_registered = false;
                        }
                        if (cursor > 0 && c.filled > 0) || c.needs_more_read {
                            next_ready.push(idx);
                        }
                    }
                    Ok(false) => {
                        if !c.writable_registered {
                            let _ = poll.registry().reregister(
                                &mut c.stream,
                                tok,
                                Interest::READABLE | Interest::WRITABLE,
                            );
                            c.writable_registered = true;
                        }
                    }
                    Err(_) => {
                        dead_idxs.push(idx);
                    }
                }
            }

            std::mem::swap(&mut ready_idxs, &mut next_ready);
        }

        if local_reqs > 0 {
            total_requests.fetch_add(local_reqs, Ordering::Relaxed);
            local_reqs = 0;
        }

        for idx in dead_idxs.drain(..) {
            if let Some(mut c) = conns[idx].take() {
                let _ = poll.registry().deregister(&mut c.stream);
                active_conns.fetch_sub(1, Ordering::Relaxed);
                free_slots.push(idx);
            }
        }
    }
}

fn parse_one_in_place(
    buf: &[u8],
    mut pos: usize,
    cfg: &ServerConfig,
    hdr_ranges: &mut Vec<(Range<usize>, Range<usize>)>,
    chunk_arena: &mut Vec<u8>,
    slots: &mut Vec<ParsedSlot>,
    sent_continue_at: Option<usize>,
) -> ParseOutcome {
    if buf.get(pos..pos + 2) == Some(b"\r\n") {
        pos += 2;
    }
    if pos >= buf.len() {
        return ParseOutcome::NeedMore;
    }

    let Some(rel_hdr_end) = find_crlf_crlf(&buf[pos..]) else {
        if buf.len() - pos > cfg.max_header_bytes {
            return ParseOutcome::Error(431);
        }
        return ParseOutcome::NeedMore;
    };
    let hdr_block_end = pos + rel_hdr_end;
    let body_start = hdr_block_end + 4;
    if rel_hdr_end > cfg.max_header_bytes {
        return ParseOutcome::Error(431);
    }

    let Some(rel_rl_end) = find_crlf(&buf[pos..body_start]) else {
        return ParseOutcome::Error(400);
    };
    let rl_end = pos + rel_rl_end;
    let rl = &buf[pos..rl_end];
    let Some(sp1) = memchr(b' ', rl) else {
        return ParseOutcome::Error(400);
    };
    let rest = &rl[sp1 + 1..];
    let Some(sp2) = memchr(b' ', rest) else {
        return ParseOutcome::Error(400);
    };
    let proto = &rest[sp2 + 1..];
    if proto.len() < 8 || !proto.starts_with(b"HTTP/1.") {
        return ParseOutcome::Error(400);
    }
    let is_http10 = proto[proto.len() - 1] == b'0';

    let method = pos..pos + sp1;
    let target_start = pos + sp1 + 1;
    let target_end = target_start + sp2;
    let (path, query) = if let Some(q) = memchr(b'?', &buf[target_start..target_end]) {
        (target_start..target_start + q, target_start + q + 1..target_end)
    } else {
        (target_start..target_end, target_end..target_end)
    };

    let hdr_start_idx = hdr_ranges.len();
    let mut hpos = rl_end + 2;
    let mut content_length: usize = 0;
    let mut has_cl = false;
    let mut is_chunked = false;
    let mut expect_continue = false;
    let mut close_conn = is_http10;

    while hpos < hdr_block_end {
        let Some(rel_eol) = find_crlf(&buf[hpos..body_start]) else {
            return ParseOutcome::Error(400);
        };
        let eol = hpos + rel_eol;
        if eol == hpos {
            break;
        }
        if hdr_ranges.len() - hdr_start_idx >= cfg.max_headers {
            return ParseOutcome::Error(431);
        }
        let line = &buf[hpos..eol];
        let Some(colon) = memchr(b':', line) else {
            return ParseOutcome::Error(400);
        };
        if colon == 0 {
            return ParseOutcome::Error(400);
        }
        let kr = trim_range(buf, hpos, hpos + colon);
        let vr = trim_range(buf, hpos + colon + 1, eol);
        let key = &buf[kr.clone()];
        let val = &buf[vr.clone()];
        hdr_ranges.push((kr, vr));

        match key.len() {
            6 if key.eq_ignore_ascii_case(b"Expect") => {
                if val.eq_ignore_ascii_case(b"100-continue") {
                    expect_continue = true;
                }
            }
            10 if key.eq_ignore_ascii_case(b"Connection") => {
                if contains_fold(val, b"close") {
                    close_conn = true;
                } else if contains_fold(val, b"keep-alive") {
                    close_conn = false;
                }
            }
            14 if key.eq_ignore_ascii_case(b"Content-Length") => {
                let Some(cl) = parse_usize_ascii(val) else {
                    return ParseOutcome::Error(400);
                };
                content_length = cl;
                has_cl = true;
            }
            17 if key.eq_ignore_ascii_case(b"Transfer-Encoding") => {
                if contains_fold(val, b"chunked") {
                    is_chunked = true;
                }
            }
            _ => {}
        }

        hpos = eol + 2;
    }

    if has_cl && content_length > cfg.max_body_bytes {
        return ParseOutcome::Error(413);
    }

    if is_chunked {
        let arena_start = chunk_arena.len();
        match decode_chunked(&buf[body_start..], chunk_arena, cfg.max_body_bytes) {
            ChunkResult::Complete(consumed) => {
                let arena_end = chunk_arena.len();
                slots.push(ParsedSlot {
                    method,
                    path,
                    query,
                    hdr_range: hdr_start_idx..hdr_ranges.len(),
                    body_in_chunk_arena: true,
                    body: arena_start..arena_end,
                    close_conn,
                });
                return ParseOutcome::Complete(body_start + consumed);
            }
            ChunkResult::NeedMore => {
                chunk_arena.truncate(arena_start);
                hdr_ranges.truncate(hdr_start_idx);
                if expect_continue && sent_continue_at != Some(body_start) {
                    return ParseOutcome::NeedMoreWithContinue(body_start);
                }
                return ParseOutcome::NeedMore;
            }
            ChunkResult::TooLarge => return ParseOutcome::Error(413),
            ChunkResult::Bad => return ParseOutcome::Error(400),
        }
    }

    let body_end = body_start + content_length;
    if body_end > buf.len() {
        hdr_ranges.truncate(hdr_start_idx);
        if expect_continue && content_length > 0 && sent_continue_at != Some(body_start) {
            return ParseOutcome::NeedMoreWithContinue(body_start);
        }
        return ParseOutcome::NeedMore;
    }

    slots.push(ParsedSlot {
        method,
        path,
        query,
        hdr_range: hdr_start_idx..hdr_ranges.len(),
        body_in_chunk_arena: false,
        body: body_start..body_end,
        close_conn,
    });
    ParseOutcome::Complete(body_end)
}

enum ChunkResult {
    Complete(usize),
    NeedMore,
    TooLarge,
    Bad,
}

fn decode_chunked(src: &[u8], dst: &mut Vec<u8>, max_body: usize) -> ChunkResult {
    let mut pos = 0usize;
    let mut total = 0usize;
    loop {
        let Some(rel_eol) = find_crlf(&src[pos..]) else {
            return ChunkResult::NeedMore;
        };
        let mut size_line = &src[pos..pos + rel_eol];
        if let Some(semi) = size_line.iter().position(|&b| b == b';') {
            size_line = &size_line[..semi];
        }
        let size_line = trim_bytes(size_line);
        let Some(chunk_len) = parse_hex_usize(size_line) else {
            return ChunkResult::Bad;
        };
        pos += rel_eol + 2;
        if chunk_len == 0 {
            loop {
                let Some(t_eol) = find_crlf(&src[pos..]) else {
                    return ChunkResult::NeedMore;
                };
                pos += t_eol + 2;
                if t_eol == 0 {
                    return ChunkResult::Complete(pos);
                }
            }
        }
        total += chunk_len;
        if total > max_body {
            return ChunkResult::TooLarge;
        }
        if pos + chunk_len + 2 > src.len() {
            return ChunkResult::NeedMore;
        }
        dst.extend_from_slice(&src[pos..pos + chunk_len]);
        pos += chunk_len;
        if &src[pos..pos + 2] != b"\r\n" {
            return ChunkResult::Bad;
        }
        pos += 2;
    }
}

#[inline]
fn write_response_bytes(out: &mut Vec<u8>, resp: &Response, close_conn: bool) {
    let body = resp.body_slice();
    if !close_conn
        && resp.status == 202
        && resp.content_type == "application/json"
        && body == br#"{"status":"accepted"}"#
    {
        out.extend_from_slice(FAST_202_ACCEPTED_KEEPALIVE);
        return;
    }
    out.extend_from_slice(status_line(resp.status));
    if resp.content_type == "application/json" {
        out.extend_from_slice(b"Content-Type: application/json\r\nContent-Length: ");
    } else {
        out.extend_from_slice(b"Content-Type: ");
        out.extend_from_slice(resp.content_type.as_bytes());
        out.extend_from_slice(b"\r\nContent-Length: ");
    }
    push_usize_ascii(out, body.len());
    if close_conn {
        out.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    } else {
        out.extend_from_slice(b"\r\nConnection: keep-alive\r\n\r\n");
    }
    if !body.is_empty() {
        out.extend_from_slice(body);
    }
}

#[inline]
fn status_line(code: u16) -> &'static [u8] {
    match code {
        200 => b"HTTP/1.1 200 OK\r\n",
        201 => b"HTTP/1.1 201 Created\r\n",
        202 => b"HTTP/1.1 202 Accepted\r\n",
        204 => b"HTTP/1.1 204 No Content\r\n",
        400 => b"HTTP/1.1 400 Bad Request\r\n",
        401 => b"HTTP/1.1 401 Unauthorized\r\n",
        403 => b"HTTP/1.1 403 Forbidden\r\n",
        404 => b"HTTP/1.1 404 Not Found\r\n",
        405 => b"HTTP/1.1 405 Method Not Allowed\r\n",
        410 => b"HTTP/1.1 410 Gone\r\n",
        413 => b"HTTP/1.1 413 Payload Too Large\r\n",
        429 => b"HTTP/1.1 429 Too Many Requests\r\n",
        431 => b"HTTP/1.1 431 Request Header Fields Too Large\r\n",
        503 => b"HTTP/1.1 503 Service Unavailable\r\n",
        _ => b"HTTP/1.1 500 Internal Server Error\r\n",
    }
}

fn error_body(code: u16) -> &'static [u8] {
    match code {
        413 => br#"{"error":"payload_too_large"}"#,
        431 => br#"{"error":"request_headers_too_large"}"#,
        _ => br#"{"error":"bad_request"}"#,
    }
}

#[inline]
fn push_usize_ascii(out: &mut Vec<u8>, mut n: usize) {
    if n == 0 {
        out.push(b'0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out.extend_from_slice(&tmp[i..]);
}

#[inline]
pub(crate) fn find_crlf(b: &[u8]) -> Option<usize> {
    let mut off = 0;
    while let Some(pos) = memchr(b'\n', &b[off..]) {
        let abs = off + pos;
        if abs > 0 && b[abs - 1] == b'\r' {
            return Some(abs - 1);
        }
        off = abs + 1;
    }
    None
}

#[inline]
pub(crate) fn find_crlf_crlf(b: &[u8]) -> Option<usize> {
    memmem::find(b, b"\r\n\r\n")
}

#[inline]
fn trim_range(buf: &[u8], mut s: usize, mut e: usize) -> Range<usize> {
    while s < e && (buf[s] == b' ' || buf[s] == b'\t') {
        s += 1;
    }
    while e > s && (buf[e - 1] == b' ' || buf[e - 1] == b'\t') {
        e -= 1;
    }
    s..e
}

#[inline]
pub(crate) fn trim_bytes(b: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = b.len();
    while s < e && (b[s] == b' ' || b[s] == b'\t') {
        s += 1;
    }
    while e > s && (b[e - 1] == b' ' || b[e - 1] == b'\t') {
        e -= 1;
    }
    &b[s..e]
}

#[inline]
pub(crate) fn contains_fold(haystack: &[u8], lower_needle: &[u8]) -> bool {
    if lower_needle.is_empty() || haystack.len() < lower_needle.len() {
        return false;
    }
    haystack.windows(lower_needle.len()).any(|w| {
        w.iter()
            .zip(lower_needle.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

#[inline]
pub(crate) fn parse_usize_ascii(b: &[u8]) -> Option<usize> {
    if b.is_empty() || b.len() > 20 {
        return None;
    }
    let mut v = 0usize;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((c - b'0') as usize)?;
    }
    Some(v)
}

#[inline]
fn parse_hex_usize(b: &[u8]) -> Option<usize> {
    if b.is_empty() || b.len() > 16 {
        return None;
    }
    let mut v = 0usize;
    for &c in b {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as usize,
            b'a'..=b'f' => (c - b'a' + 10) as usize,
            b'A'..=b'F' => (c - b'A' + 10) as usize,
            _ => return None,
        };
        v = v.checked_shl(4)?.checked_add(d)?;
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{build_wire_request, PipeConn};
    use crate::verify_request_fast;
    use hookguard_core::crypto::{sample_payload, sign_request, Provider, Verifier};
    use hookguard_core::now_unix_secs;

    #[test]
    fn fastedge_pipelining_crypto_verify_and_errors() {
        let secret = format!("edge_test_{}", hookguard_core::fast_random_hex(8));
        let verifier = Arc::new(Verifier::new(Provider::Stripe, &secret, 300));
        let v_clone = Arc::clone(&verifier);

        let srv = Server::new(
            ServerConfig::default(),
            Arc::new(move |reqs, resps| {
                let now = now_unix_secs();
                for (req, resp) in reqs.iter().zip(resps.iter_mut()) {
                    if !req.is_method(b"POST") || req.path != b"/i/stripe" {
                        resp.set_static(404, br#"{"error":"not_found"}"#);
                        continue;
                    }
                    if verify_request_fast(&v_clone, req, now).valid {
                        resp.set_static(202, br#"{"status":"accepted"}"#);
                    } else {
                        resp.set_static(401, br#"{"error":"invalid_signature"}"#);
                    }
                }
            }),
        );
        let handle = srv.spawn("127.0.0.1:0").unwrap();
        let addr_str = handle.addr().to_string();

        let now = now_unix_secs();
        let payload = sample_payload(Provider::Stripe, now);
        let signed = sign_request(Provider::Stripe, &secret, payload.clone(), now).unwrap();
        let wire_ok = build_wire_request("POST", "/i/stripe", &addr_str, &signed.headers, &payload);

        let mut bad_hdrs = signed.headers.clone();
        bad_hdrs.insert("Stripe-Signature".into(), "t=1700000000,v1=0000000000000000000000000000000000000000000000000000000000000000".into());
        let wire_bad = build_wire_request("POST", "/i/stripe", &addr_str, &bad_hdrs, &payload);

        let mut pc = PipeConn::connect(&addr_str, Duration::from_secs(3)).unwrap();
        assert_eq!(pc.do_one(&wire_ok).unwrap(), 202);
        assert_eq!(pc.do_one(&wire_bad).unwrap(), 401);

        let mut burst = Vec::with_capacity(wire_ok.len() * 64);
        for _ in 0..64 {
            burst.extend_from_slice(&wire_ok);
        }
        let (ok, non) = pc.do_raw(&burst, 64).unwrap();
        assert_eq!(ok, 64);
        assert_eq!(non, 0);
        handle.close();
    }
}

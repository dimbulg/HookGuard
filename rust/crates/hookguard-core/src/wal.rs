use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, IoSlice, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::now_unix_nanos;

const MAGIC0: u8 = b'H';
const MAGIC1: u8 = b'G';
const FORMAT_PLAIN: u8 = 1;
const FORMAT_ENC: u8 = 2;
const HEADER_SIZE: usize = 20;
const AES_NONCE_SIZE: usize = 12;
const AES_TAG_SIZE: usize = 16;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_SEG_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_SEGS: usize = 16;
const DEFAULT_BATCH_SIZE: usize = 8192;
const DEFAULT_BATCH_WAIT_MICROS: u64 = 700;

thread_local! {
    static NONCE_POOL: RefCell<([u8; 4096], usize)> = const { RefCell::new(([0u8; 4096], 4096)) };
    static ASYNC_ENC_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn next_nonce_bytes() -> [u8; AES_NONCE_SIZE] {
    let mut out = [0u8; AES_NONCE_SIZE];
    NONCE_POOL.with(|cell| {
        let mut g = cell.borrow_mut();
        if g.1 + AES_NONCE_SIZE > g.0.len() {
            let _ = getrandom::getrandom(&mut g.0);
            g.1 = 0;
        }
        let p = g.1;
        out.copy_from_slice(&g.0[p..p + AES_NONCE_SIZE]);
        g.1 = p + AES_NONCE_SIZE;
    });
    out
}

#[inline]
fn encode_frames_into(
    aead: Option<&LessSafeKey>,
    rec_type: RecordType,
    payloads: &[&[u8]],
    ts_base: i64,
    encoded: &mut Vec<u8>,
) -> Result<(), String> {
    let mut hdr = [0u8; HEADER_SIZE];
    hdr[0] = MAGIC0;
    hdr[1] = MAGIC1;
    hdr[2] = if aead.is_some() {
        FORMAT_ENC
    } else {
        FORMAT_PLAIN
    };
    hdr[3] = rec_type as u8;

    if let Some(aead) = aead {
        for (idx, raw) in payloads.iter().enumerate() {
            let ts_ns = ts_base.wrapping_add(idx as i64);
            let frame_len = AES_NONCE_SIZE + raw.len() + AES_TAG_SIZE;
            hdr[4..8].copy_from_slice(&(frame_len as u32).to_le_bytes());
            hdr[12..20].copy_from_slice(&ts_ns.to_le_bytes());

            let nonce_bytes = next_nonce_bytes();
            let nonce = Nonce::assume_unique_for_key(nonce_bytes);
            let hdr_pos = encoded.len();
            encoded.extend_from_slice(&hdr);
            encoded.extend_from_slice(&nonce_bytes);
            let ct_start = encoded.len();
            encoded.extend_from_slice(raw);
            let tag = aead
                .seal_in_place_separate_tag(nonce, Aad::empty(), &mut encoded[ct_start..])
                .map_err(|_| "wal: AES-256-GCM encryption failed".to_owned())?;
            encoded.extend_from_slice(tag.as_ref());

            let frame_body = &encoded[hdr_pos + HEADER_SIZE..];
            let crc = compute_frame_crc(
                &encoded[hdr_pos + 2..hdr_pos + 8],
                &encoded[hdr_pos + 12..hdr_pos + 20],
                frame_body,
            );
            encoded[hdr_pos + 8..hdr_pos + 12].copy_from_slice(&crc.to_le_bytes());
        }
    } else {
        for (idx, raw) in payloads.iter().enumerate() {
            let ts_ns = ts_base.wrapping_add(idx as i64);
            hdr[4..8].copy_from_slice(&(raw.len() as u32).to_le_bytes());
            hdr[12..20].copy_from_slice(&ts_ns.to_le_bytes());
            let crc = compute_frame_crc(&hdr[2..8], &hdr[12..20], raw);
            hdr[8..12].copy_from_slice(&crc.to_le_bytes());
            encoded.extend_from_slice(&hdr);
            encoded.extend_from_slice(raw);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordType {
    Event = 1,
    Attempt = 2,
    Dlq = 3,
    Delivered = 4,
    Filtered = 5,
}

impl RecordType {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Event),
            2 => Some(Self::Attempt),
            3 => Some(Self::Dlq),
            4 => Some(Self::Delivered),
            5 => Some(Self::Filtered),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    GroupCommit,
    FullFsync,
    Async,
    None,
}

impl SyncMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "group-commit" | "sync" | "strict" => Ok(Self::GroupCommit),
            "full-fsync" | "fullsync" | "full" => Ok(Self::FullFsync),
            "async" | "buffered" => Ok(Self::Async),
            "none" | "off" => Ok(Self::None),
            other => Err(format!(
                "unsupported --sync mode {other:?} (expected group-commit|full-fsync|async|none)"
            )),
        }
    }

    pub fn is_strict_sync(self) -> bool {
        matches!(self, Self::GroupCommit | Self::FullFsync)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GroupCommit => "group_commit",
            Self::FullFsync => "full_fsync",
            Self::Async => "async",
            Self::None => "none",
        }
    }
}

/// Flushes WAL file data to stable storage:
/// - `GroupCommit`: POSIX `fsync(2)` on macOS/BSD (exact 1:1 parity with Go `os.File.Sync`),
///   `fdatasync(2)` on Linux, `FlushFileBuffers` on Windows.
/// - `FullFsync`: `sync_all()` (`fcntl(F_FULLFSYNC)` on macOS for SSD DRAM-cache barrier).
#[inline]
fn durable_sync_file(f: &File, mode: SyncMode) -> io::Result<()> {
    if mode == SyncMode::FullFsync {
        return f.sync_all();
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::fsync(f.as_raw_fd()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        f.sync_data()
    }
}

#[derive(Debug, Clone)]
pub struct WalOptions {
    pub sync_mode: SyncMode,
    pub max_segment_bytes: u64,
    pub max_segments: usize,
    pub max_batch_size: usize,
    pub max_batch_wait: Duration,
    pub async_sync_every: Duration,
    pub encryption_key: Option<[u8; 32]>,
    pub shards: usize,
}

impl Default for WalOptions {
    fn default() -> Self {
        Self {
            sync_mode: SyncMode::GroupCommit,
            max_segment_bytes: DEFAULT_SEG_BYTES,
            max_segments: DEFAULT_MAX_SEGS,
            max_batch_size: DEFAULT_BATCH_SIZE,
            max_batch_wait: Duration::from_micros(DEFAULT_BATCH_WAIT_MICROS),
            async_sync_every: Duration::from_millis(50),
            encryption_key: None,
            shards: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WalRecord {
    pub rec_type: RecordType,
    pub timestamp_ns: i64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WalStats {
    pub records_written: i64,
    pub bytes_written: i64,
    pub batches_committed: i64,
    pub fsync_count: i64,
    pub avg_batch_size: f64,
    pub last_fsync_micros: i64,
    pub segments_active: usize,
    pub recovered_records: i64,
    pub truncated_tail_bytes: i64,
    pub shards: usize,
    pub encrypted: bool,
    pub sync_mode: String,
}

#[derive(Debug, Default)]
pub struct RecoveryState {
    pub all_events: Vec<WalRecord>,
    pub pending_events: Vec<WalRecord>,
    pub dlq_events: Vec<WalRecord>,
    pub delivered_count: usize,
    pub filtered_count: usize,
    pub dlq_count: usize,
    pub pending_count: usize,
    pub recovered_records: i64,
    pub truncated_tail_bytes: i64,
}

struct Completion {
    done: Mutex<Option<Result<(), String>>>,
    cv: Condvar,
}

impl Completion {
    fn new() -> Self {
        Self {
            done: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, res: Result<(), String>) {
        let mut g = self.done.lock().unwrap();
        *g = Some(res);
        self.cv.notify_one();
    }

    fn wait(&self) -> Result<(), String> {
        let mut g = self.done.lock().unwrap();
        while g.is_none() {
            g = self.cv.wait(g).unwrap();
        }
        g.take().unwrap()
    }
}

enum BatchNotify {
    Sync(Arc<Completion>),
    Callback(Box<dyn FnOnce(Result<(), String>) + Send>),
}

/// Pre-encoded contiguous frame buffer built in parallel on caller cores
/// (hardware AES-256-GCM + hardware CRC32C) so the WAL flusher performs only
/// vectored `writev` + `sync_data`.
struct PreEncodedBatch {
    encoded_bytes: Vec<u8>,
    record_count: usize,
    notify: BatchNotify,
}

struct QueueState {
    items: VecDeque<PreEncodedBatch>,
    closed: bool,
}

struct FileState {
    active_file: Option<File>,
    active_seg_id: u64,
    active_size: u64,
    segment_ids: Vec<u64>,
}

struct LaneShared {
    dir: PathBuf,
    opts: WalOptions,
    aead: Option<LessSafeKey>,
    queue_mu: Mutex<QueueState>,
    queue_cv: Condvar,
    file_mu: Mutex<FileState>,
    records_written: AtomicI64,
    bytes_written: AtomicI64,
    batches_committed: AtomicI64,
    fsync_count: AtomicI64,
    last_fsync_micros: AtomicI64,
    recovered_records: AtomicI64,
    truncated_tail_bytes: AtomicI64,
    dirty_async: AtomicBool,
    stop: AtomicBool,
}

struct WalLane {
    shared: Arc<LaneShared>,
    flusher: Mutex<Option<JoinHandle<()>>>,
    async_syncer: Mutex<Option<JoinHandle<()>>>,
}

impl WalLane {
    fn open(dir: PathBuf, opts: WalOptions) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut seg_ids = list_segment_ids(&dir)?;
        let mut recovered = 0i64;
        let mut truncated = 0i64;
        if seg_ids.is_empty() {
            seg_ids.push(1);
        } else {
            let last_id = *seg_ids.last().unwrap();
            let (recs, trunc) = heal_segment(&segment_path(&dir, last_id))?;
            recovered = recs;
            truncated = trunc;
        }
        let active_id = *seg_ids.last().unwrap();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(segment_path(&dir, active_id))?;
        let active_size = file.metadata()?.len();

        let aead = opts.encryption_key.map(|k| {
            let uk = UnboundKey::new(&AES_256_GCM, &k).expect("32-byte AES-256-GCM key");
            LessSafeKey::new(uk)
        });

        let shared = Arc::new(LaneShared {
            dir,
            opts: opts.clone(),
            aead,
            queue_mu: Mutex::new(QueueState {
                items: VecDeque::with_capacity(1024),
                closed: false,
            }),
            queue_cv: Condvar::new(),
            file_mu: Mutex::new(FileState {
                active_file: Some(file),
                active_seg_id: active_id,
                active_size,
                segment_ids: seg_ids,
            }),
            records_written: AtomicI64::new(0),
            bytes_written: AtomicI64::new(0),
            batches_committed: AtomicI64::new(0),
            fsync_count: AtomicI64::new(0),
            last_fsync_micros: AtomicI64::new(0),
            recovered_records: AtomicI64::new(recovered),
            truncated_tail_bytes: AtomicI64::new(truncated),
            dirty_async: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        });

        let flush_shared = Arc::clone(&shared);
        let flusher = thread::Builder::new()
            .name("hg-wal-flush".into())
            .spawn(move || flush_loop(flush_shared))?;

        let async_syncer = if opts.sync_mode == SyncMode::Async {
            let sync_shared = Arc::clone(&shared);
            let h = thread::Builder::new()
                .name("hg-wal-sync".into())
                .spawn(move || async_sync_loop(sync_shared))?;
            Some(h)
        } else {
            None
        };

        Ok(Self {
            shared,
            flusher: Mutex::new(Some(flusher)),
            async_syncer: Mutex::new(async_syncer),
        })
    }

    fn append_batch(&self, rec_type: RecordType, payloads: &[&[u8]]) -> Result<(), String> {
        if payloads.is_empty() {
            return Ok(());
        }
        let extra = if self.shared.aead.is_some() {
            AES_NONCE_SIZE + AES_TAG_SIZE
        } else {
            0
        };
        let mut total_bytes = 0usize;
        for p in payloads {
            if p.len() > MAX_PAYLOAD_BYTES {
                return Err("wal: payload exceeds 16 MiB frame limit".to_owned());
            }
            total_bytes += HEADER_SIZE + p.len() + extra;
        }

        // Fast direct write path for Async / None mode (zero thread wakeup +
        // zero per-batch heap allocation via thread-local encoding buffer).
        if !self.shared.opts.sync_mode.is_strict_sync() {
            return ASYNC_ENC_BUF.with(|cell| {
                let mut encoded = cell.borrow_mut();
                encoded.clear();
                if encoded.capacity() < total_bytes {
                    encoded.reserve(total_bytes);
                }
                encode_frames_into(
                    self.shared.aead.as_ref(),
                    rec_type,
                    payloads,
                    now_unix_nanos(),
                    &mut encoded,
                )?;
                let written_bytes = encoded.len();
                let mut fg = self.shared.file_mu.lock().unwrap();
                if fg.active_file.is_none() {
                    return Err("wal: closed".to_owned());
                }
                if fg.active_size + (written_bytes as u64) > self.shared.opts.max_segment_bytes
                    && fg.active_size > 0
                {
                    rotate_segment_locked(&self.shared, &mut fg)
                        .map_err(|e| format!("wal: rotate segment: {e}"))?;
                }
                fg.active_file
                    .as_mut()
                    .unwrap()
                    .write_all(&encoded)
                    .map_err(|e| format!("wal: write failed: {e}"))?;
                fg.active_size += written_bytes as u64;
                drop(fg);

                if self.shared.opts.sync_mode == SyncMode::Async {
                    self.shared.dirty_async.store(true, Ordering::Relaxed);
                }
                self.shared
                    .records_written
                    .fetch_add(payloads.len() as i64, Ordering::Relaxed);
                self.shared
                    .bytes_written
                    .fetch_add(written_bytes as i64, Ordering::Relaxed);
                self.shared.batches_committed.fetch_add(1, Ordering::Relaxed);
                Ok(())
            });
        }

        // Encode all frames in parallel on the caller core using hardware
        // ring AES-256-GCM + hardware Castagnoli CRC32C into ONE contiguous buffer.
        let mut encoded = Vec::with_capacity(total_bytes);
        encode_frames_into(
            self.shared.aead.as_ref(),
            rec_type,
            payloads,
            now_unix_nanos(),
            &mut encoded,
        )?;

        let completion = Arc::new(Completion::new());
        let req = PreEncodedBatch {
            encoded_bytes: encoded,
            record_count: payloads.len(),
            notify: BatchNotify::Sync(Arc::clone(&completion)),
        };
        {
            let mut q = self.shared.queue_mu.lock().unwrap();
            if q.closed {
                return Err("wal: closed".to_owned());
            }
            q.items.push_back(req);
            self.shared.queue_cv.notify_one();
        }
        completion.wait()
    }

    /// Non-blocking durable submission: encodes frames on the caller core,
    /// enqueues them to the WAL group-commit flusher, and invokes `on_done`
    /// ONLY after `writev + sync_data` succeeds on disk (or immediately after
    /// direct write in Async/None modes). Never blocks a reactor thread!
    fn submit_batch_callback<F: FnOnce(Result<(), String>) + Send + 'static>(
        &self,
        rec_type: RecordType,
        payloads: &[&[u8]],
        on_done: F,
    ) {
        if payloads.is_empty() {
            on_done(Ok(()));
            return;
        }
        if !self.shared.opts.sync_mode.is_strict_sync() {
            let res = self.append_batch(rec_type, payloads);
            on_done(res);
            return;
        }
        let extra = if self.shared.aead.is_some() {
            AES_NONCE_SIZE + AES_TAG_SIZE
        } else {
            0
        };
        let mut total_bytes = 0usize;
        for p in payloads {
            if p.len() > MAX_PAYLOAD_BYTES {
                on_done(Err("wal: payload exceeds 16 MiB frame limit".to_owned()));
                return;
            }
            total_bytes += HEADER_SIZE + p.len() + extra;
        }
        let mut encoded = Vec::with_capacity(total_bytes);
        if let Err(e) = encode_frames_into(
            self.shared.aead.as_ref(),
            rec_type,
            payloads,
            now_unix_nanos(),
            &mut encoded,
        ) {
            on_done(Err(e));
            return;
        }
        let req = PreEncodedBatch {
            encoded_bytes: encoded,
            record_count: payloads.len(),
            notify: BatchNotify::Callback(Box::new(on_done)),
        };
        let mut q = self.shared.queue_mu.lock().unwrap();
        if q.closed {
            drop(q);
            if let BatchNotify::Callback(cb) = req.notify {
                cb(Err("wal: closed".to_owned()));
            }
            return;
        }
        q.items.push_back(req);
        self.shared.queue_cv.notify_one();
    }

    fn replay<F: FnMut(WalRecord) -> Result<(), String>>(&self, mut f: F) -> Result<(), String> {
        let seg_ids = self.shared.file_mu.lock().unwrap().segment_ids.clone();
        let mut hdr = [0u8; HEADER_SIZE];
        for seg_id in seg_ids {
            let p = segment_path(&self.shared.dir, seg_id);
            let file = match File::open(&p) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("wal: open segment {seg_id}: {e}")),
            };
            let mut reader = BufReader::with_capacity(256 * 1024, file);
            loop {
                if let Err(e) = reader.read_exact(&mut hdr) {
                    if e.kind() == io::ErrorKind::UnexpectedEof {
                        break;
                    }
                    return Err(format!("wal: read header segment {seg_id}: {e}"));
                }
                if hdr[0] != MAGIC0 || hdr[1] != MAGIC1 {
                    break;
                }
                let ver = hdr[2];
                if ver != FORMAT_PLAIN && ver != FORMAT_ENC {
                    break;
                }
                let Some(rec_type) = RecordType::from_u8(hdr[3]) else {
                    break;
                };
                let pay_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                let want_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                let ts_ns = i64::from_le_bytes([
                    hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17], hdr[18], hdr[19],
                ]);
                if pay_len > MAX_PAYLOAD_BYTES {
                    break;
                }
                let mut payload = vec![0u8; pay_len];
                if reader.read_exact(&mut payload).is_err() {
                    break;
                }
                if compute_frame_crc(&hdr[2..8], &hdr[12..20], &payload) != want_crc {
                    break;
                }
                if ver == FORMAT_ENC {
                    let Some(ref aead) = self.shared.aead else {
                        return Err(
                            "wal: encountered encrypted WAL frame without EncryptionKey".to_owned(),
                        );
                    };
                    if payload.len() < AES_NONCE_SIZE + AES_TAG_SIZE {
                        break;
                    }
                    let mut nonce_arr = [0u8; AES_NONCE_SIZE];
                    nonce_arr.copy_from_slice(&payload[..AES_NONCE_SIZE]);
                    let nonce = Nonce::assume_unique_for_key(nonce_arr);
                    let plain = aead
                        .open_in_place(nonce, Aad::empty(), &mut payload[AES_NONCE_SIZE..])
                        .map_err(|_| format!("wal: decrypt frame in segment {seg_id} failed"))?;
                    payload = plain.to_vec();
                }
                f(WalRecord {
                    rec_type,
                    timestamp_ns: ts_ns,
                    payload,
                })?;
            }
        }
        Ok(())
    }

    fn close(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        {
            let mut q = self.shared.queue_mu.lock().unwrap();
            q.closed = true;
            self.shared.queue_cv.notify_all();
        }
        if let Some(h) = self.flusher.lock().unwrap().take() {
            let _ = h.join();
        }
        if let Some(h) = self.async_syncer.lock().unwrap().take() {
            let _ = h.join();
        }
        let mut fg = self.shared.file_mu.lock().unwrap();
        if let Some(f) = fg.active_file.take() {
            let _ = f.sync_data();
        }
    }
}

fn flush_loop(shared: Arc<LaneShared>) {
    let mut batch: Vec<PreEncodedBatch> = Vec::with_capacity(256);
    let mut last_batch_recs = 1usize;
    let max_batch = shared.opts.max_batch_size.max(1);

    loop {
        batch.clear();
        let mut batch_recs = 0usize;
        {
            let mut q = shared.queue_mu.lock().unwrap();
            while q.items.is_empty() && !q.closed {
                q = shared.queue_cv.wait(q).unwrap();
            }
            if q.items.is_empty() && q.closed {
                return;
            }
            while batch_recs < max_batch {
                if let Some(req) = q.items.pop_front() {
                    batch_recs += req.record_count;
                    batch.push(req);
                } else {
                    break;
                }
            }
            if shared.opts.sync_mode.is_strict_sync()
                && !shared.opts.max_batch_wait.is_zero()
                && batch_recs < max_batch
                && (batch_recs > 1 || last_batch_recs > 1)
                && !q.closed
            {
                let deadline = Instant::now() + shared.opts.max_batch_wait;
                while batch_recs < max_batch && !q.closed {
                    if let Some(req) = q.items.pop_front() {
                        batch_recs += req.record_count;
                        batch.push(req);
                        continue;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (new_q, wait_res) =
                        shared.queue_cv.wait_timeout(q, deadline - now).unwrap();
                    q = new_q;
                    if wait_res.timed_out() {
                        break;
                    }
                }
            }
        }

        last_batch_recs = batch_recs;
        commit_vectored(&shared, &mut batch);
    }
}

fn commit_vectored(shared: &LaneShared, batch: &mut Vec<PreEncodedBatch>) {
    if batch.is_empty() {
        return;
    }
    let total_recs: i64 = batch.iter().map(|b| b.record_count as i64).sum();
    let total_bytes: usize = batch.iter().map(|b| b.encoded_bytes.len()).sum();

    let write_res: Result<(), String> = {
        let mut fg = shared.file_mu.lock().unwrap();
        if fg.active_file.is_none() {
            Err("wal: closed".to_owned())
        } else {
            let need_rotate = fg.active_size + (total_bytes as u64)
                > shared.opts.max_segment_bytes
                && fg.active_size > 0;
            let mut res = Ok(());
            if need_rotate {
                if let Err(e) = rotate_segment_locked(shared, &mut fg) {
                    res = Err(format!("wal: rotate segment: {e}"));
                }
            }
            if res.is_ok() {
                let wr = {
                    let f = fg.active_file.as_mut().unwrap();
                    write_all_vectored(f, batch)
                        .map_err(|e| format!("wal: writev failed: {e}"))
                        .and_then(|()| {
                            let t0 = Instant::now();
                            durable_sync_file(f, shared.opts.sync_mode)
                                .map_err(|e| format!("wal: fsync failed: {e}"))?;
                            shared.fsync_count.fetch_add(1, Ordering::Relaxed);
                            shared
                                .last_fsync_micros
                                .store(t0.elapsed().as_micros() as i64, Ordering::Relaxed);
                            Ok(())
                        })
                };
                if wr.is_ok() {
                    fg.active_size += total_bytes as u64;
                }
                res = wr;
            }
            res
        }
    };

    if write_res.is_ok() {
        shared
            .records_written
            .fetch_add(total_recs, Ordering::Relaxed);
        shared
            .bytes_written
            .fetch_add(total_bytes as i64, Ordering::Relaxed);
        shared.batches_committed.fetch_add(1, Ordering::Relaxed);
    }

    for req in batch.drain(..) {
        match req.notify {
            BatchNotify::Sync(c) => c.complete(write_res.clone()),
            BatchNotify::Callback(cb) => cb(write_res.clone()),
        }
    }
}

fn write_all_vectored(f: &mut File, batch: &[PreEncodedBatch]) -> io::Result<()> {
    if batch.len() == 1 {
        return f.write_all(&batch[0].encoded_bytes);
    }
    let mut slices: Vec<IoSlice<'_>> = batch
        .iter()
        .map(|b| IoSlice::new(&b.encoded_bytes))
        .collect();
    let mut s = slices.as_mut_slice();
    while !s.is_empty() {
        let n = f.write_vectored(s)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write_vectored returned 0",
            ));
        }
        let mut rem = n;
        while !s.is_empty() && rem > 0 {
            let len = s[0].len();
            if rem >= len {
                rem -= len;
                s = &mut s[1..];
            } else {
                // Fallback for partial vectored write inside a slice.
                let tail = &s[0][rem..];
                f.write_all(tail)?;
                s = &mut s[1..];
                rem = 0;
            }
        }
    }
    Ok(())
}

fn async_sync_loop(shared: Arc<LaneShared>) {
    while !shared.stop.load(Ordering::Relaxed) {
        thread::sleep(shared.opts.async_sync_every);
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        if !shared.dirty_async.swap(false, Ordering::Relaxed) {
            continue;
        }
        // Clone file descriptor under brief lock, then run fsync WITHOUT holding file_mu
        // so concurrent writers never stall during background disk flush!
        let cloned = {
            let fg = shared.file_mu.lock().unwrap();
            fg.active_file.as_ref().and_then(|f| f.try_clone().ok())
        };
        if let Some(f) = cloned {
            let t0 = Instant::now();
            if durable_sync_file(&f, SyncMode::GroupCommit).is_ok() {
                shared.fsync_count.fetch_add(1, Ordering::Relaxed);
                shared
                    .last_fsync_micros
                    .store(t0.elapsed().as_micros() as i64, Ordering::Relaxed);
            }
        }
    }
}

fn rotate_segment_locked(shared: &LaneShared, fg: &mut FileState) -> io::Result<()> {
    if let Some(old) = fg.active_file.take() {
        if shared.opts.sync_mode != SyncMode::None {
            let _ = old.sync_data();
        }
    }
    let next_id = fg.active_seg_id + 1;
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(segment_path(&shared.dir, next_id))?;
    fg.active_file = Some(f);
    fg.active_seg_id = next_id;
    fg.active_size = 0;
    fg.segment_ids.push(next_id);
    while fg.segment_ids.len() > shared.opts.max_segments {
        let oldest = fg.segment_ids.remove(0);
        let _ = fs::remove_file(segment_path(&shared.dir, oldest));
    }
    Ok(())
}

/// Multi-lane crash-safe hardware-CRC32C + optional hardware AES-256-GCM WAL
/// with parallel caller-side encoding and vectored group-commit fsync.
pub struct ShardedWal {
    opts: WalOptions,
    lanes: Vec<WalLane>,
    rr: AtomicU64,
    closed: AtomicBool,
}

impl ShardedWal {
    pub fn open<P: AsRef<Path>>(dir: P, mut opts: WalOptions) -> Result<Self, String> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| format!("wal: mkdir {}: {e}", dir.display()))?;

        let mut shards = opts.shards;
        if shards == 0 {
            shards = match opts.sync_mode {
                SyncMode::GroupCommit | SyncMode::FullFsync => 1,
                _ => thread::available_parallelism()
                    .map(|n| n.get().min(8))
                    .unwrap_or(1),
            };
        }
        shards = shards.clamp(1, 32);
        let existing = discover_existing_lanes(&dir);
        if existing > shards {
            shards = existing;
        }
        opts.shards = shards;

        let mut lanes = Vec::with_capacity(shards);
        for i in 0..shards {
            let lane_dir = dir.join(format!("lane-{i:02}"));
            let lane = WalLane::open(lane_dir, opts.clone())
                .map_err(|e| format!("wal: open lane {i}: {e}"))?;
            lanes.push(lane);
        }

        Ok(Self {
            opts,
            lanes,
            rr: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        })
    }

    pub fn lane_count(&self) -> usize {
        self.lanes.len()
    }

    pub fn append(&self, rec_type: RecordType, payload: &[u8]) -> Result<(), String> {
        self.append_batch(rec_type, &[payload])
    }

    pub fn append_key(&self, key: &str, rec_type: RecordType, payload: &[u8]) -> Result<(), String> {
        if self.closed.load(Ordering::Relaxed) {
            return Err("wal: closed".to_owned());
        }
        let idx = (fnv1a64(key.as_bytes()) as usize) % self.lanes.len();
        self.lanes[idx].append_batch(rec_type, &[payload])
    }

    pub fn append_batch(&self, rec_type: RecordType, payloads: &[&[u8]]) -> Result<(), String> {
        if payloads.is_empty() {
            return Ok(());
        }
        if self.closed.load(Ordering::Relaxed) {
            return Err("wal: closed".to_owned());
        }
        let idx = (self.rr.fetch_add(1, Ordering::Relaxed) as usize) % self.lanes.len();
        self.lanes[idx].append_batch(rec_type, payloads)
    }

    pub fn sync_mode(&self) -> SyncMode {
        self.opts.sync_mode
    }

    /// Non-blocking durable submission for event-loop reactors: encodes frames
    /// on the caller core and invokes `on_done` strictly AFTER `sync_data()`.
    pub fn submit_batch_callback<F: FnOnce(Result<(), String>) + Send + 'static>(
        &self,
        rec_type: RecordType,
        payloads: &[&[u8]],
        on_done: F,
    ) {
        if payloads.is_empty() {
            on_done(Ok(()));
            return;
        }
        if self.closed.load(Ordering::Relaxed) {
            on_done(Err("wal: closed".to_owned()));
            return;
        }
        let idx = (self.rr.fetch_add(1, Ordering::Relaxed) as usize) % self.lanes.len();
        self.lanes[idx].submit_batch_callback(rec_type, payloads, on_done);
    }

    pub fn replay_all<F: FnMut(WalRecord) -> Result<(), String>>(&self, mut f: F) -> Result<(), String> {
        let mut all = Vec::new();
        for lane in &self.lanes {
            lane.replay(|rec| {
                all.push(rec);
                Ok(())
            })?;
        }
        all.sort_by_key(|r| r.timestamp_ns);
        for rec in all {
            f(rec)?;
        }
        Ok(())
    }

    pub fn recover_state(&self) -> Result<RecoveryState, String> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum State {
            Pending,
            Delivered,
            Filtered,
            Dlq,
        }

        let stats = self.stats();
        let mut st = RecoveryState {
            recovered_records: stats.recovered_records,
            truncated_tail_bytes: stats.truncated_tail_bytes,
            ..Default::default()
        };

        let mut order: Vec<String> = Vec::new();
        let mut event_by_id: HashMap<String, WalRecord> = HashMap::new();
        let mut state_by_id: HashMap<String, State> = HashMap::new();
        let mut dlq_by_id: HashMap<String, WalRecord> = HashMap::new();

        self.replay_all(|rec| {
            let id = extract_record_id(&rec.payload);
            match rec.rec_type {
                RecordType::Event => {
                    st.all_events.push(rec.clone());
                    if !id.is_empty() {
                        if !event_by_id.contains_key(&id) {
                            order.push(id.clone());
                        }
                        event_by_id.insert(id.clone(), rec);
                        state_by_id.insert(id, State::Pending);
                    }
                }
                RecordType::Delivered => {
                    if !id.is_empty() {
                        state_by_id.insert(id.clone(), State::Delivered);
                        dlq_by_id.remove(&id);
                    }
                }
                RecordType::Filtered => {
                    if !id.is_empty() {
                        state_by_id.insert(id.clone(), State::Filtered);
                        dlq_by_id.remove(&id);
                    }
                }
                RecordType::Dlq => {
                    if !id.is_empty() {
                        state_by_id.insert(id.clone(), State::Dlq);
                        dlq_by_id.insert(id, rec);
                    }
                }
                RecordType::Attempt => {}
            }
            Ok(())
        })?;

        for id in order {
            match state_by_id.get(&id).copied() {
                Some(State::Pending) => {
                    if let Some(ev) = event_by_id.remove(&id) {
                        st.pending_events.push(ev);
                    }
                }
                Some(State::Delivered) => st.delivered_count += 1,
                Some(State::Filtered) => st.filtered_count += 1,
                Some(State::Dlq) => {
                    st.dlq_count += 1;
                    if let Some(d) = dlq_by_id.remove(&id) {
                        st.dlq_events.push(d);
                    }
                }
                None => {}
            }
        }
        st.pending_count = st.pending_events.len();
        Ok(st)
    }

    pub fn stats(&self) -> WalStats {
        let mut agg = WalStats {
            shards: self.lanes.len(),
            encrypted: self.opts.encryption_key.is_some(),
            sync_mode: self.opts.sync_mode.as_str().to_owned(),
            ..Default::default()
        };
        for lane in &self.lanes {
            agg.records_written += lane.shared.records_written.load(Ordering::Relaxed);
            agg.bytes_written += lane.shared.bytes_written.load(Ordering::Relaxed);
            agg.batches_committed += lane.shared.batches_committed.load(Ordering::Relaxed);
            agg.fsync_count += lane.shared.fsync_count.load(Ordering::Relaxed);
            agg.recovered_records += lane.shared.recovered_records.load(Ordering::Relaxed);
            agg.truncated_tail_bytes += lane.shared.truncated_tail_bytes.load(Ordering::Relaxed);
            let micros = lane.shared.last_fsync_micros.load(Ordering::Relaxed);
            if micros > agg.last_fsync_micros {
                agg.last_fsync_micros = micros;
            }
            agg.segments_active += lane.shared.file_mu.lock().unwrap().segment_ids.len();
        }
        if agg.batches_committed > 0 {
            agg.avg_batch_size = (agg.records_written as f64) / (agg.batches_committed as f64);
        }
        agg
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        for lane in &self.lanes {
            lane.close();
        }
    }
}

impl Drop for ShardedWal {
    fn drop(&mut self) {
        self.close();
    }
}

#[inline]
fn compute_frame_crc(meta: &[u8], ts: &[u8], payload: &[u8]) -> u32 {
    let mut c = crc32c::crc32c(meta);
    c = crc32c::crc32c_append(c, ts);
    crc32c::crc32c_append(c, payload)
}

fn segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id:010}.wal"))
}

fn list_segment_ids(dir: &Path) -> io::Result<Vec<u64>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(base) = s.strip_suffix(".wal") {
            if let Ok(id) = base.parse::<u64>() {
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    Ok(ids)
}

fn discover_existing_lanes(dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut max_idx: isize = -1;
    for entry in rd.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name();
        if let Some(s) = name.to_str() {
            if let Some(rest) = s.strip_prefix("lane-") {
                if let Ok(n) = rest.parse::<isize>() {
                    if n > max_idx {
                        max_idx = n;
                    }
                }
            }
        }
    }
    (max_idx + 1) as usize
}

fn heal_segment(path: &Path) -> io::Result<(i64, i64)> {
    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(e) => return Err(e),
    };
    let file_size = file.metadata()?.len();
    if file_size == 0 {
        return Ok((0, 0));
    }

    let mut reader = BufReader::with_capacity(256 * 1024, &file);
    let mut hdr = [0u8; HEADER_SIZE];
    let mut payload = Vec::with_capacity(8192);
    let mut valid_offset = 0u64;
    let mut valid_records = 0i64;

    loop {
        if reader.read_exact(&mut hdr).is_err() {
            break;
        }
        if hdr[0] != MAGIC0 || hdr[1] != MAGIC1 || (hdr[2] != FORMAT_PLAIN && hdr[2] != FORMAT_ENC)
        {
            break;
        }
        let pay_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let want_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if pay_len > MAX_PAYLOAD_BYTES {
            break;
        }
        payload.resize(pay_len, 0);
        if reader.read_exact(&mut payload).is_err() {
            break;
        }
        if compute_frame_crc(&hdr[2..8], &hdr[12..20], &payload) != want_crc {
            break;
        }
        valid_records += 1;
        valid_offset += (HEADER_SIZE + pay_len) as u64;
    }

    let mut truncated = 0i64;
    if valid_offset < file_size {
        truncated = (file_size - valid_offset) as i64;
        file.set_len(valid_offset)?;
        file.sync_data()?;
    }
    Ok((valid_records, truncated))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

fn extract_record_id(payload: &[u8]) -> String {
    for pat in [b"\"id\":\"".as_slice(), b"\"event_id\":\"".as_slice()] {
        if let Some(pos) = find_subslice(payload, pat) {
            let start = pos + pat.len();
            if let Some(rel_end) = payload[start..].iter().position(|&b| b == b'"') {
                let slice = &payload[start..start + rel_end];
                if !slice.contains(&b'\\') {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        return s.to_owned();
                    }
                }
            }
        }
    }
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) {
        if let Some(id) = v.get("id").and_then(|x| x.as_str()) {
            return id.to_owned();
        }
        if let Some(id) = v.get("event_id").and_then(|x| x.as_str()) {
            return id.to_owned();
        }
    }
    String::new()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_wal_roundtrip_state_machine_and_torn_tail_healing() {
        let dir = std::env::temp_dir().join(format!("hg-rust-wal-test-{}", crate::fast_random_hex(8)));
        let _ = fs::remove_dir_all(&dir);
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).unwrap();

        let wal = ShardedWal::open(
            &dir,
            WalOptions {
                sync_mode: SyncMode::GroupCommit,
                encryption_key: Some(key),
                shards: 2,
                ..Default::default()
            },
        )
        .unwrap();

        for i in 0..40 {
            let id = format!("evt_{i:03}");
            let body = format!(r#"{{"id":"{id}","secret":"top-secret-marker-999"}}"#);
            wal.append_key(&id, RecordType::Event, body.as_bytes()).unwrap();
            if i < 15 {
                let m = format!(r#"{{"id":"{id}"}}"#);
                wal.append_key(&id, RecordType::Delivered, m.as_bytes()).unwrap();
            } else if i < 25 {
                let m = format!(r#"{{"id":"{id}"}}"#);
                wal.append_key(&id, RecordType::Filtered, m.as_bytes()).unwrap();
            } else if i < 30 {
                let m = format!(r#"{{"id":"{id}","error":"503"}}"#);
                wal.append_key(&id, RecordType::Dlq, m.as_bytes()).unwrap();
            }
        }
        wal.close();

        let seg0 = dir.join("lane-00").join("0000000001.wal");
        let raw = fs::read(&seg0).unwrap();
        assert!(find_subslice(&raw, b"top-secret-marker-999").is_none());
        let mut f = OpenOptions::new().append(true).open(&seg0).unwrap();
        f.write_all(&[b'H', b'G', 2, 1, 0xFF, 0, 0, 0, 0xDE, 0xAD]).unwrap();
        drop(f);

        let wal2 = ShardedWal::open(
            &dir,
            WalOptions {
                sync_mode: SyncMode::GroupCommit,
                encryption_key: Some(key),
                shards: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(wal2.lane_count(), 2);
        let st = wal2.recover_state().unwrap();
        assert_eq!(st.all_events.len(), 40);
        assert_eq!(st.delivered_count, 15);
        assert_eq!(st.filtered_count, 10);
        assert_eq!(st.dlq_count, 5);
        assert_eq!(st.pending_count, 10);
        assert_eq!(st.truncated_tail_bytes, 10);

        let _ = fs::remove_dir_all(&dir);
    }
}

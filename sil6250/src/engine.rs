// SPDX-License-Identifier: GPL-2.0
//! SIL6250 TLS-PSK capture engine.

use std::io::{self, Read, Write};
use std::ptr::NonNull;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

use openssl::ssl::{
    HandshakeError, Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions,
    SslSessionCacheMode, SslStream, SslVerifyMode, SslVersion,
};

use crate::proto::{
    checksum, PETAIT_ACCESS_WIDTH_32BIT, PETAIT_CMD_INIT, PETAIT_CMD_KEY_ID,
    PETAIT_CMD_MODULE_INFO, PETAIT_CMD_POLL, PETAIT_CMD_SET_PSK, PETAIT_CMD_TLS_CTRL,
    PETAIT_CMD_TLS_DATA, PETAIT_DIR_IN, PETAIT_DIR_OUT, PETAIT_OUTER_TYPE_STD,
};
use crate::psk;
use crate::secret::SecretBox;
use crate::transport::{
    since_boot, sleep_offset, slept_since, PetaicDev, PETAIC_READ_CHUNK_MAX, PETAIC_TX_BUF_SIZE, PETAIC_XFER_DEFER_TX_CLEAR,
    PETAIC_XFER_NO_IRQ, PETAIC_XFER_READ_ONLY,
};

// ---- PSK keys --------------------------------------------------------------

// Firmware fallback keys. A sensor that has never been handed a key (cmd 0x27,
// see psk.rs) accepts one of these on some units and none of them on others.
struct PskEntry {
    name: &'static str,
    key: [u8; 32],
}

static PSK_KEYS: &[PskEntry] = &[
    PskEntry {
        name: "shiba",
        key: [
            0x73, 0x50, 0x10, 0x37, 0x39, 0xbf, 0xbc, 0x8e, 0x68, 0xd6, 0xc9, 0xa8, 0x94, 0x27,
            0x99, 0x34, 0x3d, 0x82, 0xc7, 0x2f, 0x01, 0x5d, 0x00, 0x62, 0x0f, 0x79, 0x14, 0x2c,
            0xdf, 0xc3, 0x4c, 0x81,
        ],
    },
    PskEntry {
        name: "saintbernard",
        key: [
            0xee, 0x9a, 0xbb, 0x5a, 0x2b, 0x9e, 0xc3, 0x4a, 0x81, 0x66, 0x4b, 0x53, 0xc2, 0xcf,
            0xcd, 0xd8, 0x55, 0xf2, 0x0a, 0x62, 0x2c, 0x4d, 0xa2, 0xe8, 0xf5, 0x1e, 0xe2, 0x4e,
            0x95, 0x10, 0xdd, 0x2b,
        ],
    },
    PskEntry {
        name: "chihuahua",
        key: [
            0x58, 0x7d, 0x3f, 0x96, 0x2e, 0x3d, 0x7e, 0xa1, 0xf0, 0x8c, 0x0f, 0xb7, 0x9c, 0x03,
            0x78, 0x4d, 0x9f, 0xec, 0x2d, 0x1f, 0x97, 0xf7, 0x6c, 0x7f, 0x5d, 0x2f, 0x66, 0xed,
            0x43, 0x2d, 0x9f, 0xe9,
        ],
    },
    PskEntry {
        name: "bordercollie",
        key: [
            0x10, 0x58, 0x5a, 0x35, 0xac, 0x1e, 0x78, 0xce, 0x4f, 0x30, 0x8d, 0xe7, 0x35, 0x2d,
            0xd1, 0xaf, 0x62, 0x53, 0x95, 0x00, 0xdb, 0xe7, 0x1b, 0xe2, 0x15, 0xd7, 0xab, 0x51,
            0xae, 0x9f, 0xe3, 0x40,
        ],
    },
];

/// Where the handshake PSK comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PskMode {
    /// `Provision`, then `Legacy` if the sensor does not take the key.
    Auto,
    /// Push a fresh random key to the sensor (cmd 0x27) before each handshake.
    #[default]
    Provision,
    /// Push the exact blob the Windows driver was traced sending.
    Replay,
    /// No provisioning: handshake with the firmware fallback key ring.
    Legacy,
}

impl PskMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PskMode::Auto => "auto",
            PskMode::Provision => "provision",
            PskMode::Replay => "replay",
            PskMode::Legacy => "legacy",
        }
    }
}

impl FromStr for PskMode {
    type Err = io::Error;

    fn from_str(s: &str) -> io::Result<Self> {
        match s {
            "auto" => Ok(PskMode::Auto),
            "provision" => Ok(PskMode::Provision),
            "replay" => Ok(PskMode::Replay),
            "legacy" => Ok(PskMode::Legacy),
            _ => Err(io::Error::from_raw_os_error(nix::libc::EINVAL)),
        }
    }
}

// One handshake attempt: the key to use and, if it has to be pushed to the
// sensor first, the cmd 0x27 blob carrying it.
#[derive(Clone)]
struct KeyPlan {
    name: &'static str,
    key: [u8; 32],
    blob: Option<[u8; psk::PSK_BLOB_LEN]>,
}

impl Drop for KeyPlan {
    fn drop(&mut self) {
        self.key.zeroize();
        if let Some(blob) = &mut self.blob {
            blob.zeroize();
        }
    }
}

impl KeyPlan {
    fn ring(idx: usize) -> Self {
        KeyPlan { name: PSK_KEYS[idx].name, key: PSK_KEYS[idx].key, blob: None }
    }

    fn provision_secret() -> io::Result<SecretBox<Self>> {
        // Allocate isolated MADV_DONTDUMP+mlock pages first with zero bytes,
        // then populate key and cmd 0x27 blob directly inside those pages so
        // ephemeral key material never touches the normal stack.
        let mut plan = SecretBox::new(KeyPlan {
            name: "provision",
            key: [0u8; psk::PSK_LEN],
            blob: Some([0u8; psk::PSK_BLOB_LEN]),
        })?;
        let KeyPlan { key, blob, .. } = &mut *plan;
        psk::fill_random_blob(key, blob.as_mut().expect("provision blob missing"))?;
        Ok(plan)
    }

    fn replay() -> Self {
        KeyPlan { name: "replay", key: psk::WINDOWS_KEY, blob: Some(psk::WINDOWS_BLOB) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsDir {
    HostToSensor,
    SensorToHost,
}

/// Everything observed during one handshake attempt, for diagnostics.
/// The `Vec` fields hold raw mailbox reads (data at offset 7).
#[derive(Clone, Debug)]
pub struct HandshakeAttempt {
    /// `"provision"`, `"replay"`, or the fallback ring key name.
    pub key_name: &'static str,
    /// The key was pushed to the sensor with cmd 0x27 first.
    pub provisioned: bool,
    pub module_info: Option<Vec<u8>>,
    pub key_id_before: Option<Vec<u8>>,
    pub set_psk_ack: Option<Vec<u8>>,
    pub set_psk_acked: bool,
    pub turn_on_tls: Option<Vec<u8>>,
    /// Only with [`Engine::set_key_id_readback`].
    pub key_id_after: Option<Vec<u8>>,
    /// TLS byte stream as it crossed the mailbox, in order.
    pub tls: Vec<(TlsDir, Vec<u8>)>,
    /// PSK identity from the sensor's ClientKeyExchange.
    pub identity: Option<Vec<u8>>,
    /// `SHA384(key)[..32]` for a provisioned key.
    pub expected_identity: Option<[u8; psk::IDENTITY_LEN]>,
    /// `None` if the handshake completed.
    pub error: Option<String>,
}

impl Drop for HandshakeAttempt {
    fn drop(&mut self) {
        if let Some(buf) = &mut self.module_info {
            buf.zeroize();
        }
        if let Some(buf) = &mut self.key_id_before {
            buf.zeroize();
        }
        if let Some(buf) = &mut self.set_psk_ack {
            buf.zeroize();
        }
        if let Some(buf) = &mut self.turn_on_tls {
            buf.zeroize();
        }
        if let Some(buf) = &mut self.key_id_after {
            buf.zeroize();
        }
        for (_, buf) in &mut self.tls {
            buf.zeroize();
        }
        if let Some(buf) = &mut self.identity {
            buf.zeroize();
        }
        if let Some(buf) = &mut self.expected_identity {
            buf.zeroize();
        }
    }
}

// ---- image geometry --------------------------------------------------------

pub const IMG_W: usize = 64;
pub const IMG_H: usize = 80;
pub const IMG_SIZE: usize = IMG_W * IMG_H; // 5120
const IMG_CKSUM_LEN: usize = 4;
const IMG_TOTAL: usize = IMG_SIZE + IMG_CKSUM_LEN;

const SC_RX_OFF: usize = 7; // data window offset in raw mailbox reads
const SC_TX_MAX: usize = 480;
const IMG_CTRL_PARAM: u8 = 0x3c;
/// `capture_through_session` finger_ms sentinel: skip the finger-detect poll.
const NO_DETECT: u32 = u32::MAX;
/// After a cold boot the sensor stays in power-on-auth mode for about 180 s and
/// reports "no finger" (cmd 0x11) even with one present. One image request
/// ends that mode early. The window covers the firmware timeout with margin.
const POA_WINDOW: Duration = Duration::from_secs(240);
/// Failed wakes are retried on later captures, up to this many per wake period.
const DETECT_WAKE_MAX_TRIES: u32 = 3;
static DETECT_WAKE: Mutex<DetectWake> = Mutex::new(DetectWake { slept: None, tries: 0, done: false });

/// Finger detection can be blind after power-up or sleep until an image has
/// been requested. Tracks whether this process did so since the last sleep.
struct DetectWake {
    slept: Option<Duration>,
    tries: u32,
    done: bool,
}

impl DetectWake {
    fn due(&mut self, slept: Duration) -> bool {
        if self.slept.is_none_or(|last| slept_since(last, slept)) {
            *self = DetectWake { slept: Some(slept), tries: 0, done: false };
        }
        !self.done && self.tries < DETECT_WAKE_MAX_TRIES
    }
}
const IMG_BULK0_LEN: u32 = 3109;
const IMG_BULK0_RETRIES: u32 = 6;
const IMG_CONT_RETRIES: u32 = 8;
const IMG_MAX_RECORDS: i32 = 64;
const CAPTURE_ATTEMPTS: u32 = 6;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
const IMAGE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_MAX_WOULD_BLOCKS: usize = 64;

// Windows waits ~100 ms before sending the key, up to 500 ms for its ack, and
// ~150 ms after turning TLS on. Only the provisioning path takes these sleeps.
const SET_PSK_PRE_MS: u64 = 100;
const SET_PSK_ACK_MS: u32 = 500;
const SET_PSK_TLS_ON_MS: u64 = 150;
const HS_TRACE_MAX: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Handshake,
    Image,
}

// ---- shared engine state ---------------------------------------------------

struct EngineShared {
    dev: PetaicDev,
    verbose: bool,
    skip_prelude_20: bool,
    phase: Phase,
    // image-phase record buffer
    rec: [u8; 4096],
    rec_len: usize,
    rec_off: usize,
    rec_idx: i32,
    last_head: [u8; 16],
    // handshake-phase stream leftover
    hs_leftover: [u8; 512],
    hs_leftover_len: usize,
    hs_leftover_off: usize,
    handshake_deadline: Option<Instant>,
    image_deadline: Option<Instant>,
    // handshake-phase TLS transcript (diagnostics)
    record_host_tx: bool,
    hs_trace: Vec<(TlsDir, Vec<u8>)>,
    hs_trace_len: usize,
}

impl Drop for EngineShared {
    fn drop(&mut self) {
        self.rec.zeroize();
        self.last_head.zeroize();
        self.hs_leftover.zeroize();
        for (_, buf) in &mut self.hs_trace {
            buf.zeroize();
        }
    }
}

impl EngineShared {
    fn hs_trace_push(&mut self, dir: TlsDir, data: &[u8]) {
        if self.phase != Phase::Handshake
            || (dir == TlsDir::HostToSensor && !self.record_host_tx)
            || self.hs_trace_len + data.len() > HS_TRACE_MAX
        {
            return;
        }
        self.hs_trace_len += data.len();
        self.hs_trace.push((dir, data.to_vec()));
    }
}

// ---- custom BIO ------------------------------------------------------------

struct TransportBio(NonNull<EngineShared>);

impl std::fmt::Debug for TransportBio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TransportBio")
    }
}

// SAFETY: Engine is used single-threaded (spawn_blocking).
unsafe impl Send for TransportBio {}

impl Read for TransportBio {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let e = unsafe { self.0.as_mut() };

        if e.phase == Phase::Image {
            if e.rec_off >= e.rec_len {
                img_pull_record(e)?;
            }
            let n = (e.rec_len - e.rec_off).min(buf.len());
            buf[..n].copy_from_slice(&e.rec[e.rec_off..e.rec_off + n]);
            e.rec_off += n;
            return Ok(n);
        }

        // Handshake phase: drain leftover first.
        if e.hs_leftover_len > e.hs_leftover_off {
            let n = (e.hs_leftover_len - e.hs_leftover_off).min(buf.len());
            buf[..n]
                .copy_from_slice(&e.hs_leftover[e.hs_leftover_off..e.hs_leftover_off + n]);
            e.hs_leftover_off += n;
            return Ok(n);
        }
        e.hs_leftover_len = 0;
        e.hs_leftover_off = 0;

        // Read into a local buffer first to avoid borrowing e.hs_leftover
        // and &mut e simultaneously.
        let deadline = e.handshake_deadline;
        for _ in 0..12 {
            let mut tmp = Zeroizing::new([0u8; 512]);
            let got = read_chunk(&mut e.dev, &mut tmp[..], deadline)?;
            if got > 0 {
                e.hs_trace_push(TlsDir::SensorToHost, &tmp[..got]);
                e.hs_leftover[..got].copy_from_slice(&tmp[..got]);
                e.hs_leftover_len = got;
                let n = got.min(buf.len());
                buf[..n].copy_from_slice(&e.hs_leftover[..n]);
                e.hs_leftover_off = n;
                return Ok(n);
            }
        }
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }
}

impl Write for TransportBio {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let e = unsafe { self.0.as_mut() };
        e.hs_trace_push(TlsDir::HostToSensor, buf);
        bio_send(&mut e.dev, buf, e.handshake_deadline)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---- low-level transport helpers -------------------------------------------

fn bounded_timeout(deadline: Option<Instant>, default_ms: u32) -> io::Result<u32> {
    let Some(deadline) = deadline else {
        return Ok(default_ms);
    };
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
    let remaining_ms = remaining.as_millis().max(1).min(u32::MAX as u128) as u32;
    Ok(default_ms.min(remaining_ms))
}

fn write_chunk(
    dev: &mut PetaicDev,
    data: &[u8],
    deadline: Option<Instant>,
) -> io::Result<()> {
    if data.is_empty() || data.len() > 255 {
        return Err(io::Error::from_raw_os_error(nix::libc::EINVAL));
    }
    let payload_len = (data.len() - 1) + 4;
    if payload_len > SC_TX_MAX {
        return Err(io::Error::from_raw_os_error(nix::libc::EINVAL));
    }
    let mut tx = Zeroizing::new([0u8; SC_TX_MAX]);
    if data.len() > 1 {
        tx[..data.len() - 1].copy_from_slice(&data[1..]);
    }
    let mut rx = Zeroizing::new([0u8; 64]);
    let timeout_ms = bounded_timeout(deadline, 500)?;
    dev.xfer_raw(
        0x00,                        // SC_CMD_WRITE
        0x02,                        // SC_DIR_WRITE
        data.len() as u8,
        (data.len() as u8).wrapping_add(15),
        data[0] as u32,
        &tx[..payload_len],
        &mut rx[..],
        1,
        timeout_ms,
        0,
    )?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum StreamChunk {
    Empty,
    Continue,
    Data(usize),
}

fn parse_stream_chunk(rx: &[u8], want: usize) -> io::Result<StreamChunk> {
    if rx.len() < SC_RX_OFF || rx[0] == 0xff || rx[0] != 0x5a {
        return Ok(StreamChunk::Empty);
    }
    let navail = (rx[3] as usize) | ((rx[4] as usize) << 8);
    if navail == 0 {
        return Ok(StreamChunk::Empty);
    }
    if navail == 1 && rx[SC_RX_OFF] == 0x5a {
        return Ok(StreamChunk::Continue);
    }
    if navail > want || SC_RX_OFF + navail > rx.len() {
        return Err(io::Error::from_raw_os_error(nix::libc::EPROTO));
    }
    Ok(StreamChunk::Data(navail))
}

// Drain one TLS stream chunk from cmd 0x22 reads into `out`. Returns byte count.
fn read_chunk(
    dev: &mut PetaicDev,
    out: &mut [u8],
    deadline: Option<Instant>,
) -> io::Result<usize> {
    let want = out.len().min(512);
    let rx_cap = (SC_RX_OFF + want + 16).min(PETAIC_READ_CHUNK_MAX) & !7;
    let mut rx = Zeroizing::new([0u8; PETAIC_READ_CHUNK_MAX]);

    // Bound the lone-marker continuation loop: a wedged sensor that keeps
    // returning the 0x5A continuation marker would otherwise spin forever,
    // hanging the capture thread (and the login sensor) indefinitely.
    const MAX_CONTINUATIONS: u32 = 64;
    let mut continuations = 0u32;

    loop {
        let timeout_ms = bounded_timeout(deadline, 350)?;
        let r = dev.xfer_raw(
            0,
            0,
            0,
            0,
            0,
            &[],
            &mut rx[..rx_cap],
            1,
            timeout_ms,
            PETAIC_XFER_READ_ONLY,
        );
        let got = match r {
            Err(ref e) if e.raw_os_error() == Some(nix::libc::ETIMEDOUT) => return Ok(0),
            Err(e) => return Err(e),
            Ok(n) => n,
        };
        match parse_stream_chunk(&rx[..got], want)? {
            StreamChunk::Empty => return Ok(0),
            StreamChunk::Continue => {
                continuations += 1;
                if continuations >= MAX_CONTINUATIONS {
                    return Ok(0);
                }
            }
            StreamChunk::Data(navail) => {
                out[..navail].copy_from_slice(&rx[SC_RX_OFF..SC_RX_OFF + navail]);
                return Ok(navail);
            }
        }
    }
}

// bio_send: fragment a TLS record stream into write_chunk calls.
fn bio_send(
    dev: &mut PetaicDev,
    buf: &[u8],
    deadline: Option<Instant>,
) -> io::Result<()> {
    let mut p = buf;
    while !p.is_empty() {
        if p.len() < 5 {
            write_chunk(dev, p, deadline)?;
            break;
        }
        let rlen = ((p[3] as usize) << 8) | p[4] as usize;
        write_chunk(dev, &p[..5], deadline)?;
        p = &p[5..];
        let mut body = rlen.min(p.len());
        while body > 0 {
            let c = body.min(255);
            write_chunk(dev, &p[..c], deadline)?;
            p = &p[c..];
            body -= c;
        }
    }
    Ok(())
}

// ---- handshake prelude -----------------------------------------------------

fn hex(p: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(p.len() * 2);
    for &b in p {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// Length of a raw mailbox response carrying `data_len` bytes: 7-byte head,
// data, 4-byte checksum, qword padding.
fn resp_len(data_len: usize) -> usize {
    (SC_RX_OFF + data_len + 4 + 7) & !7
}

fn read_key_id(dev: &mut PetaicDev, deadline: Option<Instant>) -> Option<Vec<u8>> {
    let tx = [0u8; 7];
    let mut rx = Zeroizing::new([0u8; 256]);
    let timeout_ms = bounded_timeout(deadline, 500).ok()?;
    dev.xfer_raw(
        PETAIT_CMD_KEY_ID,
        0x01,
        0x04,
        0x13,
        psk::KEY_ID_LEN as u32,
        &tx,
        &mut rx[..],
        0,
        timeout_ms,
        0,
    )
    .ok()
    .map(|_| rx[..resp_len(psk::KEY_ID_LEN)].to_vec())
}

// Hand the sensor its PSK (cmd 0x27) and wait for the 0xaa ack.
fn send_psk(
    dev: &mut PetaicDev,
    blob: &[u8; psk::PSK_BLOB_LEN],
    verbose: bool,
    att: &mut HandshakeAttempt,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let mut payload = SecretBox::<[u8; psk::SET_PSK_PAYLOAD]>::zeroed_bytes()?;
    let be32 = psk::fill_set_psk_args(blob, &mut payload);
    let mut rx = Zeroizing::new([0u8; 64]);
    let ack_ms = bounded_timeout(deadline, SET_PSK_ACK_MS)?;
    // Keep the obfuscated PSK frame wiped across both the initial transfer and
    // any stale-IRQ retry read, without clearing TX SRAM before the retry completes.
    let mut dev = dev.tx_wipe_guard(PETAIC_TX_BUF_SIZE);
    // One try only: a missing ack is the caller's cue to fall back, not to
    // push the key again.
    dev.xfer_raw(
        PETAIT_CMD_SET_PSK, psk::SET_PSK_DIR, psk::SET_PSK_WIDTH, psk::SET_PSK_OUTER, be32,
        &payload[..], &mut rx[..], 1, ack_ms, PETAIC_XFER_DEFER_TX_CLEAR,
    )?;
    // The level IRQ can fire on the previous transaction's leftover and hand
    // us that response again; give the real answer one more window.
    if rx[0] != 0x5a || rx[1] != PETAIT_CMD_SET_PSK {
        let retry_ms = bounded_timeout(deadline, SET_PSK_ACK_MS)?;
        let _ = dev.xfer_raw(
            0,
            0,
            0,
            0,
            0,
            &[],
            &mut rx[..],
            1,
            retry_ms,
            PETAIC_XFER_READ_ONLY,
        );
        dev.check_control()?;
    }
    att.set_psk_ack = Some(rx[..resp_len(1)].to_vec());
    att.set_psk_acked = psk::is_set_psk_ack(&rx[..]);
    if verbose {
        eprintln!(
            "[engine] cmd 0x27 response {} -> {}",
            hex(&rx[..resp_len(1)]),
            if att.set_psk_acked { "acked" } else { "NOT acked" }
        );
    }
    if !att.set_psk_acked {
        return Err(io::Error::from_raw_os_error(nix::libc::EPROTO));
    }
    Ok(())
}

// 0x20 module info, 0x01, 0x28 key id, [0x27 set PSK], 0x22 "turn on TLS".
fn sc_prelude(
    dev: &mut PetaicDev,
    skip_20: bool,
    blob: Option<&[u8; psk::PSK_BLOB_LEN]>,
    verbose: bool,
    att: &mut HandshakeAttempt,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let tx = [0u8; 11];
    let mut rx = Zeroizing::new([0u8; 256]);
    if !skip_20 {
        let t = bounded_timeout(deadline, 500)?;
        if dev
            .xfer_raw(PETAIT_CMD_MODULE_INFO, 0x01, 0x04, 0x13, 128, &tx[..7], &mut rx[..], 0, t, 0)
            .is_ok()
        {
            att.module_info = Some(rx[..resp_len(128)].to_vec());
        }
    }
    let reg01: &[u8] = &[0x01, 0x08, 0xff, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let t = bounded_timeout(deadline, 500)?;
    let _ = dev.xfer_raw(0x01, 0x00, 0x08, 0x17, 0x08, reg01, &mut rx[..], 0, t, 0);
    dev.check_control()?;
    att.key_id_before = read_key_id(dev, deadline);
    if verbose {
        // All zeros on a sensor that has not been keyed since power-up.
        match att.key_id_before.as_deref().and_then(psk::key_id_from_response) {
            Some(id) => eprintln!("[engine] key id (cmd 0x28): {}", hex(id)),
            None => eprintln!("[engine] key id (cmd 0x28): no valid response"),
        }
    }
    if let Some(blob) = blob {
        dev.pause(Duration::from_millis(SET_PSK_PRE_MS))?;
        send_psk(dev, blob, verbose, att, deadline)?;
    }
    let t = bounded_timeout(deadline, 500)?;
    match dev.xfer_raw(0x22, 0x01, 0x04, 0x13, 1, &tx[..7], &mut rx[..], 0, t, 0) {
        Ok(_) => att.turn_on_tls = Some(rx[..resp_len(1)].to_vec()),
        Err(_) => dev.check_control()?,
    }
    if blob.is_some() {
        dev.pause(Duration::from_millis(SET_PSK_TLS_ON_MS))?;
    }
    dev.check_control()?;
    Ok(())
}

// ---- image-phase bulk record reader ----------------------------------------

fn img_pull_record(e: &mut EngineShared) -> io::Result<()> {
    if e.rec_idx >= IMG_MAX_RECORDS {
        return Err(io::Error::from_raw_os_error(nix::libc::EPROTO));
    }
    let mut rx = Zeroizing::new([0u8; PETAIC_READ_CHUNK_MAX]);

    let r = if e.rec_idx == 0 {
        let region = [((IMG_BULK0_LEN >> 8) & 0xff) as u8, 0, 0, 0, 0, 0, 0];
        let mut result = Err(io::Error::from_raw_os_error(nix::libc::ETIMEDOUT));
        for _ in 0..IMG_BULK0_RETRIES {
            let timeout_ms = bounded_timeout(e.image_deadline, 400)?;
            result = e.dev.xfer_raw(
                PETAIT_CMD_TLS_DATA, PETAIT_DIR_OUT, PETAIT_ACCESS_WIDTH_32BIT,
                PETAIT_OUTER_TYPE_STD, IMG_BULK0_LEN & 0xff, &region, &mut rx[..], 1, timeout_ms, 0,
            );
            match &result {
                Err(e2) if e2.raw_os_error() == Some(nix::libc::ETIMEDOUT) => continue,
                Err(_) => break,
                Ok(n) if *n > SC_RX_OFF
                    && (rx[SC_RX_OFF] == 0x17 || rx[SC_RX_OFF] == 0x16) =>
                {
                    break
                }
                Ok(_) => e.dev.pause(Duration::from_millis(60))?,
            }
        }
        result
    } else {
        let mut result = Err(io::Error::from_raw_os_error(nix::libc::ETIMEDOUT));
        for _ in 0..IMG_CONT_RETRIES {
            e.dev.pause(Duration::from_millis(40))?;
            let timeout_ms = bounded_timeout(e.image_deadline, 700)?;
            result = e.dev.xfer_raw(0, 0, 0, 0, 0, &[], &mut rx[..], 2, timeout_ms, PETAIC_XFER_READ_ONLY);
            match &result {
                Err(e2) if e2.raw_os_error() == Some(nix::libc::ETIMEDOUT) => continue,
                Err(_) => break,
                // Stale duplicate: head matches the previous accepted record.
                Ok(n) if *n >= 16 && rx[..16] == e.last_head => continue,
                Ok(_) => break,
            }
        }
        result
    };

    let n = r?;
    if n < 16 || rx[0] != 0x5a {
        return Err(io::Error::from_raw_os_error(nix::libc::EPROTO));
    }
    let data_len = (rx[3] as usize) | ((rx[4] as usize) << 8);
    if data_len == 0 || SC_RX_OFF + data_len > n || data_len > e.rec.len() {
        return Err(io::Error::from_raw_os_error(nix::libc::EPROTO));
    }
    e.rec[..data_len].copy_from_slice(&rx[SC_RX_OFF..SC_RX_OFF + data_len]);
    e.last_head.copy_from_slice(&rx[..16]);
    e.rec_len = data_len;
    e.rec_off = 0;
    e.rec_idx += 1;
    Ok(())
}

// ---- finger polling --------------------------------------------------------

fn poll_finger_state(dev: &mut PetaicDev, timeout_ms: u32, wanted: u8) -> io::Result<bool> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    while Instant::now() < deadline {
        dev.check_control()?;
        let mut state = [0xffu8];
        if dev.xfer(PETAIT_CMD_POLL, PETAIT_DIR_OUT, PETAIT_ACCESS_WIDTH_32BIT,
                    &[], &mut state, 1, 2, 10).is_ok() && state[0] == wanted {
            dev.check_control()?;
            return Ok(true);
        }
        dev.check_control()?;
        dev.pause(Duration::from_millis(20).min(deadline.saturating_duration_since(Instant::now())))?;
    }
    Ok(false)
}

fn request_image(dev: &mut PetaicDev) -> io::Result<()> {
    let region = [IMG_CTRL_PARAM, 0, 0, 0, 0, 0, 0];
    let mut rx = Zeroizing::new([0u8; 64]);
    dev.xfer_raw(
        PETAIT_CMD_TLS_CTRL, PETAIT_DIR_IN, PETAIT_ACCESS_WIDTH_32BIT,
        PETAIT_OUTER_TYPE_STD, 0, &region, &mut rx[..], 1, 10, PETAIC_XFER_NO_IRQ,
    )?;
    Ok(())
}

// ---- TLS session -----------------------------------------------------------

fn build_ssl_context(
    key: &[u8; 32],
    expected_identity: Option<[u8; psk::IDENTITY_LEN]>,
    verbose: bool,
) -> io::Result<SslContext> {
    let mut key_buf = SecretBox::<[u8; 32]>::zeroed_bytes()?;
    key_buf.copy_from_slice(key);
    let mut b = SslContextBuilder::new(SslMethod::tls_server())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    b.set_verify(SslVerifyMode::NONE);
    b.set_options(
        SslOptions::NO_COMPRESSION
            | SslOptions::NO_TICKET
            | SslOptions::NO_RENEGOTIATION
            | SslOptions::CIPHER_SERVER_PREFERENCE,
    );
    b.set_session_cache_mode(SslSessionCacheMode::OFF);
    b.set_cipher_list("PSK-AES256-GCM-SHA384:PSK-AES128-GCM-SHA256")
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    b.set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    b.set_max_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    b.set_psk_server_callback(move |_ssl, identity, psk_buf| {
        if psk_buf.len() < key_buf.len()
            || expected_identity.is_some_and(|want| {
                !identity.is_some_and(|seen| psk::cstr_identity_matches(seen, &want))
            })
        {
            return Ok(0);
        }
        if verbose {
            // OpenSSL passes the identity as a C string: it stops at the first
            // zero byte, so an unkeyed sensor's all-zero identity shows up
            // empty. The full identity is checked after the handshake.
            let id = identity.unwrap_or(&[]);
            eprintln!("[engine] sensor PSK identity [{}]: {}", id.len(), hex(id));
            if let Some(want) = &expected_identity {
                eprintln!(
                    "[engine] identity {} SHA384(key)[..32] {}",
                    if psk::cstr_identity_matches(id, want) { "==" } else { "!=" },
                    hex(want)
                );
            }
        }
        psk_buf[..key_buf.len()].copy_from_slice(&key_buf[..]);
        Ok(key_buf.len())
    });
    Ok(b.build())
}

fn validate_peer_identity(seen: Option<&[u8]>, expected: Option<&[u8; psk::IDENTITY_LEN]>) -> io::Result<()> {
    if let Some(want) = expected {
        if !seen.is_some_and(|got| psk::identity_eq(got, want)) {
            return Err(io::Error::from_raw_os_error(nix::libc::EPROTO));
        }
    }
    Ok(())
}

fn verify_session_security<S>(stream: &SslStream<S>) -> io::Result<()> {
    let ssl = stream.ssl();
    if ssl.version_str() != "TLSv1.2" {
        return Err(io::Error::from_raw_os_error(nix::libc::EPROTO));
    }
    let cipher_ok = matches!(
        ssl.current_cipher().map(|c| c.name()),
        Some("PSK-AES256-GCM-SHA384" | "PSK-AES128-GCM-SHA256")
    );
    if !cipher_ok || ssl.session_reused() {
        return Err(io::Error::from_raw_os_error(nix::libc::EPROTO));
    }
    Ok(())
}

fn do_accept(
    ssl: Ssl,
    bio: TransportBio,
    deadline: Instant,
) -> io::Result<SslStream<TransportBio>> {
    let mut mid = match ssl.accept(bio) {
        Ok(s) => return Ok(s),
        Err(HandshakeError::WouldBlock(m)) => m,
        Err(e) => return Err(io::Error::new(io::ErrorKind::Other, format!("{e:?}"))),
    };
    for _ in 0..HANDSHAKE_MAX_WOULD_BLOCKS {
        if Instant::now() >= deadline {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        mid = match mid.handshake() {
            Ok(s) => return Ok(s),
            Err(HandshakeError::WouldBlock(m)) => m,
            Err(e) => return Err(io::Error::new(io::ErrorKind::Other, format!("{e:?}"))),
        };
    }
    Err(io::Error::from(io::ErrorKind::TimedOut))
}

// ---- public Engine ---------------------------------------------------------

/// SIL6250 capture engine: owns the device, TLS session, and all state.
///
/// Blocking; run inside `tokio::task::spawn_blocking` for async callers.
pub struct Engine {
    // Dropped before freeing `shared` in `Drop`, since `TransportBio` holds a
    // raw pointer into `shared`. Backed by page-isolated `SecretBox` (storing a
    // raw `NonNull`, not `Box`) so mutating `EngineShared` outside OpenSSL
    // callbacks never aliases a `Box` unique/noalias pointer and its pages stay
    // excluded from core dumps (`MADV_DONTDUMP`) and swap (best-effort `mlock`).
    session: Option<SslStream<TransportBio>>,
    shared: SecretBox<EngineShared>,
    forced_key: Option<usize>,
    psk_mode: PskMode,
    // Auto mode: the sensor did not ack cmd 0x27, stop offering it.
    provision_refused: bool,
    last_set_psk_acked: bool,
    key_id_readback: bool,
    record_attempts: bool,
    attempts: Vec<HandshakeAttempt>,
}

// SAFETY: Engine is self-contained and used from one thread at a time.
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        // Drop the TLS session (and its `TransportBio` pointer) before Rust
        // drops `self.shared`.
        self.session = None;
    }
}

impl Engine {
    #[inline]
    fn shared_mut(&mut self) -> &mut EngineShared {
        // SAFETY: `Engine` is single-threaded and callers never keep this
        // borrow live while `do_accept` or `SslStream` invokes `TransportBio`.
        unsafe { self.shared.as_non_null().as_mut() }
    }

    /// Open the kernel device at `devpath`. No TLS handshake yet.
    pub fn open(devpath: &str) -> io::Result<Self> {
        let dev = PetaicDev::open(devpath)?;
        let shared = SecretBox::new(EngineShared {
            dev,
            verbose: false,
            skip_prelude_20: false,
            phase: Phase::Handshake,
            rec: [0; 4096],
            rec_len: 0,
            rec_off: 0,
            rec_idx: 0,
            last_head: [0; 16],
            hs_leftover: [0; 512],
            hs_leftover_len: 0,
            hs_leftover_off: 0,
            handshake_deadline: None,
            image_deadline: None,
            record_host_tx: true,
            hs_trace: Vec::new(),
            hs_trace_len: 0,
        })?;
        Ok(Engine {
            session: None,
            shared,
            forced_key: None,
            psk_mode: PskMode::default(),
            provision_refused: false,
            last_set_psk_acked: false,
            key_id_readback: false,
            record_attempts: true,
            attempts: Vec::new(),
        })
    }

    pub fn set_control(&mut self, control: crate::control::OperationControl) {
        self.shared_mut().dev.set_control(control);
    }

    pub fn set_verbose(&mut self, v: bool) {
        let shared = self.shared_mut();
        shared.verbose = v;
        shared.dev.verbose = v;
    }

    /// With verbose on: dump whole mailbox frames, not just the first 32
    /// bytes. For diagnostic tools; far too noisy for the daemon's journal.
    pub fn set_full_dump(&mut self, v: bool) {
        self.shared_mut().dev.dump_full = v;
    }

    /// Choose where the handshake PSK comes from (default [`PskMode::Provision`]).
    pub fn set_psk_mode(&mut self, mode: PskMode) {
        if self.psk_mode != mode {
            self.session_drop();
        }
        self.psk_mode = mode;
        self.provision_refused = false;
    }

    pub fn psk_mode(&self) -> PskMode {
        self.psk_mode
    }

    /// Re-read the key id (cmd 0x28) after every handshake attempt, to see
    /// whether the sensor took a provisioned key. Diagnostic only: Windows
    /// never issues this read on a live TLS session, so do not capture on a
    /// session established with this on.
    pub fn set_key_id_readback(&mut self, v: bool) {
        self.key_id_readback = v;
    }

    /// Control whether [`HandshakeAttempt`] transcripts are retained for
    /// diagnostics (`true` by default). Production callers such as FFI disable
    /// this so handshake transcripts and identity digests are zeroized and
    /// dropped immediately after validation.
    pub fn set_record_attempts(&mut self, v: bool) {
        self.record_attempts = v;
        self.shared_mut().record_host_tx = v;
        if !v {
            self.attempts.clear();
        }
    }

    /// Force a specific fallback PSK by name (`"shiba"` etc.); `None` cycles
    /// all four. Applies to [`PskMode::Legacy`] and the legacy leg of `Auto`.
    pub fn set_key(&mut self, name: Option<&str>) -> io::Result<()> {
        match name {
            None => {
                self.forced_key = None;
                Ok(())
            }
            Some(n) => {
                let idx = PSK_KEYS
                    .iter()
                    .position(|k| k.name == n)
                    .ok_or_else(|| io::Error::from_raw_os_error(nix::libc::EINVAL))?;
                self.forced_key = Some(idx);
                Ok(())
            }
        }
    }

    fn session_drop(&mut self) {
        self.session = None;
        let shared = self.shared_mut();
        shared.rec.zeroize();
        shared.rec_len = 0;
        shared.rec_off = 0;
        shared.last_head.zeroize();
        shared.hs_leftover.zeroize();
        shared.hs_leftover_len = 0;
        shared.hs_leftover_off = 0;
    }

    fn session_handshake(&mut self, plan: &KeyPlan, deadline: Instant) -> io::Result<()> {
        self.session_drop();
        let verbose = {
            let shared = self.shared_mut();
            shared.phase = Phase::Handshake;
            for (_, buf) in &mut shared.hs_trace {
                buf.zeroize();
            }
            shared.hs_trace.clear();
            shared.hs_trace_len = 0;
            shared.verbose
        };
        if verbose {
            eprintln!(
                "[engine] handshake with key '{}'{}",
                plan.name,
                if plan.blob.is_some() { " (provisioned via cmd 0x27)" } else { "" }
            );
        }

        let mut att = HandshakeAttempt {
            key_name: plan.name,
            provisioned: plan.blob.is_some(),
            module_info: None,
            key_id_before: None,
            set_psk_ack: None,
            set_psk_acked: false,
            turn_on_tls: None,
            key_id_after: None,
            tls: Vec::new(),
            identity: None,
            expected_identity: plan.blob.as_ref().map(|_| psk::identity(&plan.key)),
            error: None,
        };

        let ctx = build_ssl_context(&plan.key, att.expected_identity, verbose)?;
        let ssl = Ssl::new(&ctx).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        let prelude = {
            let shared = self.shared_mut();
            sc_prelude(
                &mut shared.dev,
                shared.skip_prelude_20,
                plan.blob.as_ref(),
                verbose,
                &mut att,
                Some(deadline),
            )
        };
        let res = match prelude {
            Ok(()) => {
                self.shared_mut().handshake_deadline = Some(deadline);
                let result = do_accept(ssl, TransportBio(self.shared.as_non_null()), deadline);
                self.shared_mut().handshake_deadline = None;
                result
            }
            Err(e) => Err(e),
        };

        att.tls = std::mem::take(&mut self.shared_mut().hs_trace);
        let from_sensor: Zeroizing<Vec<u8>> = Zeroizing::new(
            att.tls
                .iter()
                .filter(|(dir, _)| *dir == TlsDir::SensorToHost)
                .flat_map(|(_, data)| data.iter().copied())
                .collect(),
        );
        att.identity = psk::client_psk_identity(&from_sensor);

        if self.key_id_readback {
            att.key_id_after = read_key_id(&mut self.shared_mut().dev, Some(deadline));
            if verbose {
                let id = att.key_id_after.as_deref().and_then(psk::key_id_from_response);
                eprintln!(
                    "[engine] key id readback: {}{}",
                    id.map_or("no valid response".into(), hex),
                    match (id, plan.blob.as_ref()) {
                        (Some(id), Some(_)) if id == psk::key_id_data(&plan.key) =>
                            " == SHA384(key)",
                        (Some(_), Some(_)) => " != SHA384(key)",
                        _ => "",
                    }
                );
            }
        }

        let res = res.and_then(|stream| {
            verify_session_security(&stream)?;
            validate_peer_identity(att.identity.as_deref(), att.expected_identity.as_ref())?;
            Ok(stream)
        });
        let res = match res {
            Ok(stream) => {
                if verbose {
                    eprintln!("[engine] *** HANDSHAKE OK ***");
                }
                self.session = Some(stream);
                Ok(())
            }
            Err(e) => {
                if verbose {
                    eprintln!("[engine] handshake with key '{}' failed: {}", plan.name, e);
                }
                att.error = Some(e.to_string());
                Err(e)
            }
        };
        self.last_set_psk_acked = att.set_psk_acked;
        if self.record_attempts {
            self.attempts.push(att);
        }
        res
    }

    fn legacy_handshake(&mut self, deadline: Instant) -> io::Result<()> {
        if let Some(k) = self.forced_key {
            return self.session_handshake(&KeyPlan::ring(k), deadline);
        }
        for k in 0..PSK_KEYS.len() {
            self.shared_mut().dev.check_control()?;
            if Instant::now() >= deadline {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            if self.session_handshake(&KeyPlan::ring(k), deadline).is_ok() {
                return Ok(());
            }
        }
        Err(io::Error::from_raw_os_error(nix::libc::EIO))
    }

    fn session_ensure(&mut self) -> io::Result<()> {
        self.shared_mut().dev.check_control()?;
        if self.session.is_some() {
            return Ok(());
        }
        self.drain_pending()?;
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        self.attempts.clear();
        let result = match self.psk_mode {
            PskMode::Legacy => self.legacy_handshake(deadline),
            PskMode::Provision => {
                let plan = KeyPlan::provision_secret()?;
                self.session_handshake(&plan, deadline)
            }
            PskMode::Replay => self.session_handshake(&KeyPlan::replay(), deadline),
            PskMode::Auto => {
                if !self.provision_refused {
                    // An RNG failure must not cost us the legacy attempt either.
                    let provisioned = match KeyPlan::provision_secret() {
                        Ok(plan) => self.session_handshake(&plan, deadline),
                        Err(e) => Err(e),
                    };
                    if provisioned.is_ok() {
                        return self.shared_mut().dev.check_control();
                    }
                    // Sleep or cancellation says nothing about firmware support.
                    self.shared_mut().dev.check_control()?;
                    // No ack means this firmware does not take cmd 0x27 (or
                    // choked on it): don't offer it again on this engine. An
                    // acked key whose handshake then failed may just be a
                    // flaky handshake, so that is retried next time round.
                    if !self.last_set_psk_acked {
                        self.provision_refused = true;
                    }
                    if self.shared_mut().verbose {
                        eprintln!("[engine] provisioning failed; falling back to legacy keys");
                    }
                    // Let the sensor settle; the legacy attempt then restarts
                    // from a full prelude, exactly as it did before cmd 0x27.
                    self.shared_mut().dev.pause(Duration::from_millis(150))?;
                }
                self.legacy_handshake(deadline)
            }
        };
        self.shared_mut().dev.check_control()?;
        result
    }

    /// Drop any session and run the prelude + TLS handshake now, without
    /// waiting for a finger. See [`Engine::handshake_attempts`] for details.
    pub fn handshake(&mut self) -> io::Result<()> {
        self.session_drop();
        self.session_ensure()
    }

    /// What happened in each attempt of the most recent (re)handshake, in
    /// order; on success the last entry is the one that completed.
    pub fn handshake_attempts(&self) -> &[HandshakeAttempt] {
        &self.attempts
    }

    /// Firmware version (cmd 0x1b), e.g. `[0, 0, 32, 15]`.
    pub fn firmware_version(&mut self) -> io::Result<[u8; 4]> {
        let mut fw = [0u8; 4];
        self.shared_mut().dev.xfer(
            PETAIT_CMD_INIT, PETAIT_DIR_OUT, PETAIT_ACCESS_WIDTH_32BIT, &[], &mut fw, 4, 3, 10,
        )?;
        Ok(fw)
    }

    fn capture_through_session(
        &mut self,
        img: &mut [u8; IMG_SIZE],
        finger_ms: u32,
    ) -> io::Result<()> {
        {
            let shared = self.shared_mut();
            shared.phase = Phase::Image;
            shared.rec_len = 0;
            shared.rec_off = 0;
            shared.rec_idx = 0;
            shared.last_head = [0; 16];

            if finger_ms != NO_DETECT && !poll_finger_state(&mut shared.dev, finger_ms, 0x01)? {
                return Err(io::Error::from_raw_os_error(nix::libc::ETIMEDOUT));
            }

            // Arm only after finger is confirmed down; 0x37 is one-shot.
            request_image(&mut shared.dev)?;
            shared.dev.pause(Duration::from_millis(120))?;
        }

        let mut plain = SecretBox::<[u8; IMG_TOTAL]>::zeroed_bytes()?;
        let mut off = 0usize;
        let deadline = Instant::now() + IMAGE_TRANSFER_TIMEOUT;
        self.shared_mut().image_deadline = Some(deadline);
        let read_res = (|| -> io::Result<()> {
            let ssl = self
                .session
                .as_mut()
                .ok_or_else(|| io::Error::from_raw_os_error(nix::libc::EIO))?;
            while off < IMG_TOTAL {
                if Instant::now() >= deadline {
                    return Err(io::Error::from_raw_os_error(nix::libc::EIO));
                }
                match ssl.read(&mut plain[off..]) {
                    Ok(0) => return Err(io::Error::from_raw_os_error(nix::libc::EIO)),
                    Ok(n) => off += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // Image read timed out after request_image(): the TLS stream
                        // may be desynced, so return EIO to trigger session_drop() + retry
                        // rather than ETIMEDOUT (which capture_frame treats as "no finger").
                        return Err(io::Error::from_raw_os_error(nix::libc::EIO));
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })();
        let verbose = {
            let shared = self.shared_mut();
            shared.image_deadline = None;
            shared.rec.zeroize();
            shared.rec_len = 0;
            shared.rec_off = 0;
            shared.last_head.zeroize();
            shared.verbose
        };
        read_res?;

        let want = checksum(&plain[..IMG_SIZE]);
        let got = u32::from_le_bytes(plain[IMG_SIZE..IMG_SIZE + 4].try_into().unwrap());
        if want != got {
            if verbose {
                eprintln!(
                    "[engine] checksum mismatch got 0x{:08x} want 0x{:08x}",
                    got, want
                );
            }
            return Err(io::Error::from_raw_os_error(nix::libc::EIO));
        }
        img.copy_from_slice(&plain[..IMG_SIZE]);
        Ok(())
    }

    /// Discard responses left staged in the mailbox by an earlier session.
    pub fn drain_pending(&mut self) -> io::Result<u32> {
        self.shared_mut().dev.drain_pending()
    }

    /// One raw finger-state poll (cmd 0x11). `None` if the sensor is silent.
    pub fn poll_state(&mut self) -> Option<u8> {
        let mut state = [0xffu8];
        self.shared_mut().dev
            .xfer(PETAIT_CMD_POLL, PETAIT_DIR_OUT, PETAIT_ACCESS_WIDTH_32BIT, &[], &mut state, 1, 2, 10)
            .ok()
            .map(|_| state[0])
    }

    /// Request one image without waiting for finger detection.
    pub fn capture_frame_nodetect(&mut self, img: &mut [u8; IMG_SIZE]) -> io::Result<()> {
        self.session_ensure()?;
        let result = self.capture_through_session(img, NO_DETECT);
        if result.is_err() {
            img.zeroize();
            self.session_drop();
        }
        result
    }

    /// Re-enable finger detection with one image request whose frame is
    /// discarded, at most once per process and sleep cycle once it succeeds.
    fn wake_finger_detect(&mut self) -> io::Result<()> {
        let slept = sleep_offset()?;
        {
            let mut wake = DETECT_WAKE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if !wake.due(slept) {
                return Ok(());
            }
            wake.tries += 1;
        }
        let result = SecretBox::<[u8; IMG_SIZE]>::zeroed_bytes()
            .and_then(|mut frame| self.capture_frame_nodetect(&mut frame));
        self.shared_mut().dev.check_control()?;
        match result {
            Ok(()) => {
                DETECT_WAKE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).done = true;
            }
            Err(error) if self.shared_mut().verbose => {
                eprintln!("[engine] finger-detect wake failed ({error})");
            }
            Err(_) => {}
        }
        Ok(())
    }

    /// Capture one raw 5120-byte image frame directly into `img`.
    ///
    /// Waits up to `finger_ms` for a finger, lazily (re)establishes the TLS
    /// session, and retries on a desynced GCM stream without staging an extra
    /// return-value copy on the stack.
    pub fn capture_frame_into(&mut self, img: &mut [u8; IMG_SIZE], finger_ms: u32) -> io::Result<()> {
        for attempt in 0..CAPTURE_ATTEMPTS {
            self.shared_mut().dev.check_control()?;
            if attempt == 0 {
                // Right after boot the sensor is known to be blind; later on
                // only wake it when a wait sees no finger.
                if since_boot()? <= POA_WINDOW {
                    self.wake_finger_detect()?;
                }
            }
            self.session_ensure()?;
            let fm = if attempt == 0 { finger_ms } else { 3000 };
            match self.capture_through_session(img, fm) {
                Ok(()) => {
                    self.shared_mut().dev.check_control()?;
                    return Ok(());
                }
                Err(ref e) if e.raw_os_error() == Some(nix::libc::ETIMEDOUT) && attempt == 0 => {
                    self.shared_mut().dev.check_control()?;
                    self.wake_finger_detect()?;
                    return Err(io::Error::from_raw_os_error(nix::libc::ETIMEDOUT));
                }
                Err(e) => {
                    img.zeroize();
                    self.session_drop();
                    self.shared_mut().dev.check_control()?;
                    if self.shared_mut().verbose {
                        eprintln!(
                            "[engine] attempt {} failed ({}); re-handshaking",
                            attempt + 1,
                            e
                        );
                    }
                    self.shared_mut().dev.pause(Duration::from_millis(150))?;
                }
            }
        }
        Err(io::Error::from_raw_os_error(nix::libc::ETIMEDOUT))
    }

    /// Capture one raw 5120-byte image frame.
    ///
    /// Waits up to `finger_ms` for a finger, lazily (re)establishes the TLS
    /// session, and retries on a desynced GCM stream.
    pub fn capture_frame(&mut self, finger_ms: u32) -> io::Result<[u8; IMG_SIZE]> {
        let mut img = Zeroizing::new([0u8; IMG_SIZE]);
        self.capture_frame_into(&mut img, finger_ms)?;
        Ok(*img)
    }

    /// Wait for the finger to lift (returns `true`) or for `timeout_ms` to elapse.
    pub fn wait_finger_up(&mut self, timeout_ms: u32) -> bool {
        poll_finger_state(&mut self.shared_mut().dev, timeout_ms, 0x00).unwrap_or(false)
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;

    #[test]
    fn detect_wake_runs_once_per_sleep_cycle_with_bounded_retries() {
        let mut wake = DetectWake { slept: None, tries: 0, done: false };
        let awake = Duration::from_secs(5);
        assert!(wake.due(awake));
        wake.done = true;
        assert!(!wake.due(awake));
        let resumed = awake + Duration::from_secs(30);
        for _ in 0..DETECT_WAKE_MAX_TRIES {
            assert!(wake.due(resumed));
            wake.tries += 1;
        }
        assert!(!wake.due(resumed));
        assert!(wake.due(resumed + Duration::from_secs(1)));
    }

    #[test]
    fn expired_handshake_budget_is_rejected() {
        let deadline = Instant::now() - Duration::from_millis(1);
        assert_eq!(
            bounded_timeout(Some(deadline), 350).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn stream_chunk_validates_le16_length_and_bounds() {
        assert_eq!(parse_stream_chunk(&[0x5a; 6], 512).unwrap(), StreamChunk::Empty);
        assert_eq!(parse_stream_chunk(&[0xff; 16], 512).unwrap(), StreamChunk::Empty);
        assert_eq!(
            parse_stream_chunk(&[0x5a, 0x22, 0x04, 0, 0, 0, 0, 0], 512).unwrap(),
            StreamChunk::Empty
        );
        assert_eq!(
            parse_stream_chunk(&[0x5a, 0x22, 0x04, 1, 0, 0, 0, 0x5a], 512).unwrap(),
            StreamChunk::Continue
        );
        // Valid le16 length > 255 bytes (300 = 0x012c).
        let mut big = vec![0u8; SC_RX_OFF + 300];
        big[0] = 0x5a;
        big[3] = 0x2c;
        big[4] = 0x01;
        assert_eq!(parse_stream_chunk(&big, 512).unwrap(), StreamChunk::Data(300));
        // Exceeds caller buffer want -> EPROTO instead of silent truncation.
        assert_eq!(
            parse_stream_chunk(&big, 256).unwrap_err().raw_os_error(),
            Some(nix::libc::EPROTO)
        );
        // Declared length exceeds actual RX read -> EPROTO instead of panic/truncation.
        assert_eq!(
            parse_stream_chunk(&big[..SC_RX_OFF + 299], 512).unwrap_err().raw_os_error(),
            Some(nix::libc::EPROTO)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ssl::SslConnector;
    use std::os::unix::net::UnixStream;

    // Records everything the peer sends, like the handshake transcript does.
    #[derive(Debug)]
    struct Tap(UnixStream, Vec<u8>);

    impl Read for Tap {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1.extend_from_slice(&buf[..n]);
            Ok(n)
        }
    }

    impl Write for Tap {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    // Play the sensor: a TLS 1.2 PSK client presenting SHA384(key)[..32].
    fn sensor(sock: UnixStream, key: [u8; 32]) -> std::thread::JoinHandle<bool> {
        sensor_identity(sock, key, psk::identity(&key))
    }

    fn sensor_identity(sock: UnixStream, key: [u8; 32], presented: [u8; psk::IDENTITY_LEN]) -> std::thread::JoinHandle<bool> {
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        std::thread::spawn(move || {
            let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
            b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            b.set_cipher_list("PSK-AES256-GCM-SHA384").unwrap();
            b.set_psk_client_callback(move |_ssl, _hint, identity, psk| {
                identity[..psk::IDENTITY_LEN].copy_from_slice(&presented);
                identity[psk::IDENTITY_LEN] = 0;
                psk[..32].copy_from_slice(&key);
                Ok(32)
            });
            let ctx = b.build().into_context();
            Ssl::new(&ctx).unwrap().connect(sock).is_ok()
        })
    }

    #[test]
    fn provisioned_key_handshake_and_identity() {
        let (host, dev) = UnixStream::pair().unwrap();
        let client = sensor(dev, psk::WINDOWS_KEY);
        let want = psk::identity(&psk::WINDOWS_KEY);
        let ctx = build_ssl_context(&psk::WINDOWS_KEY, Some(want), false).unwrap();
        let stream = Ssl::new(&ctx).unwrap().accept(Tap(host, Vec::new())).unwrap();
        assert!(client.join().unwrap());
        assert_eq!(stream.ssl().current_cipher().unwrap().name(), "PSK-AES256-GCM-SHA384");
        assert_eq!(psk::client_psk_identity(&stream.get_ref().1).as_deref(), Some(&want[..]));
        validate_peer_identity(psk::client_psk_identity(&stream.get_ref().1).as_deref(), Some(&want)).unwrap();
    }

    #[test]
    fn wrong_key_fails_handshake() {
        let (host, dev) = UnixStream::pair().unwrap();
        let client = sensor(dev, psk::WINDOWS_KEY);
        let ctx = build_ssl_context(&PSK_KEYS[0].key, None, false).unwrap();
        assert!(Ssl::new(&ctx).unwrap().accept(Tap(host, Vec::new())).is_err());
        assert!(!client.join().unwrap());
    }

    #[test]
    fn provisioned_session_rejects_public_fallback_key() {
        let (host, dev) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let key = [0x42; 32];
        let want = psk::identity(&key);
        let client = sensor_identity(dev, PSK_KEYS[0].key, want);
        let ctx = build_ssl_context(&key, Some(want), false).unwrap();
        assert!(Ssl::new(&ctx).unwrap().accept(host).is_err());
        assert!(!client.join().unwrap());
    }

    #[test]
    fn correct_key_with_wrong_identity_fails_handshake() {
        let (host, dev) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let key = [0x42; 32];
        let want = psk::identity(&key);
        let mut wrong = want;
        wrong[0] ^= 0x01;
        let client = sensor_identity(dev, key, wrong);
        let ctx = build_ssl_context(&key, Some(want), false).unwrap();
        assert!(Ssl::new(&ctx).unwrap().accept(host).is_err());
        assert!(!client.join().unwrap());
    }

    #[test]
    fn truncated_callback_identity_requires_full_wire_check() {
        let key = [0x42; 32];
        let mut want = [0x51; psk::IDENTITY_LEN];
        want[4] = 0;
        for mismatch in [false, true] {
            let (host, dev) = UnixStream::pair().unwrap();
            host.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut presented = want;
            if mismatch {
                presented[5] ^= 0x01;
            }
            let client = sensor_identity(dev, key, presented);
            let ctx = build_ssl_context(&key, Some(want), false).unwrap();
            let stream = Ssl::new(&ctx).unwrap().accept(Tap(host, Vec::new())).unwrap();
            assert!(client.join().unwrap());
            let seen = psk::client_psk_identity(&stream.get_ref().1).unwrap();
            assert_eq!(seen, want[..4]);
            assert!(validate_peer_identity(Some(&seen), Some(&want)).is_err());
            let mut record = vec![0x16, 0x03, 0x03, 0, 38, 0x10, 0, 0, 34, 0, 32];
            record.extend_from_slice(&presented);
            let full = psk::client_psk_identity(&record).unwrap();
            let checked = validate_peer_identity(Some(&full), Some(&want));
            assert_eq!(checked.is_ok(), !mismatch);
        }
        assert!(validate_peer_identity(None, Some(&want)).is_err());
        assert!(validate_peer_identity(Some(&want[..4]), Some(&want)).is_err());
        assert!(validate_peer_identity(None, None).is_ok());
    }

    #[test]
    fn psk_mode_parse() {
        for m in [PskMode::Auto, PskMode::Provision, PskMode::Replay, PskMode::Legacy] {
            assert_eq!(m.as_str().parse::<PskMode>().unwrap(), m);
        }
        assert!("shiba".parse::<PskMode>().is_err());
        assert_eq!(PskMode::default(), PskMode::Provision);
    }

    #[test]
    fn ssl_context_prefers_aes256_and_disables_resumption() {
        // Even when the client prefers AES128 first, server preference picks AES256
        // and session tickets / resumption stay disabled across connections.
        let ctx = build_ssl_context(&psk::WINDOWS_KEY, None, false).unwrap();
        let key = psk::WINDOWS_KEY;
        let presented = psk::identity(&key);
        let connect_client = move |sock: UnixStream, saved: Option<openssl::ssl::SslSession>| {
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            std::thread::spawn(move || {
                let mut b = SslConnector::builder(SslMethod::tls_client()).unwrap();
                b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
                b.set_cipher_list("PSK-AES128-GCM-SHA256:PSK-AES256-GCM-SHA384").unwrap();
                b.set_psk_client_callback(move |_ssl, _hint, identity, psk| {
                    identity[..psk::IDENTITY_LEN].copy_from_slice(&presented);
                    identity[psk::IDENTITY_LEN] = 0;
                    psk[..32].copy_from_slice(&key);
                    Ok(32)
                });
                let cctx = b.build().into_context();
                let mut ssl = Ssl::new(&cctx).unwrap();
                if let Some(sess) = saved {
                    unsafe {
                        ssl.set_session(&sess).unwrap();
                    }
                }
                let stream = ssl.connect(sock).ok()?;
                Some((
                    stream.ssl().session().map(|s| s.to_owned()),
                    stream.ssl().session_reused(),
                ))
            })
        };

        let (host1, dev1) = UnixStream::pair().unwrap();
        host1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let c1 = connect_client(dev1, None);
        let s1 = Ssl::new(&ctx).unwrap().accept(host1).unwrap();
        let (saved_sess, reused1) = c1.join().unwrap().unwrap();
        assert!(!reused1);
        assert!(!s1.ssl().session_reused());
        assert_eq!(s1.ssl().current_cipher().unwrap().name(), "PSK-AES256-GCM-SHA384");
        verify_session_security(&s1).unwrap();

        let (host2, dev2) = UnixStream::pair().unwrap();
        host2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let c2 = connect_client(dev2, saved_sess);
        let s2 = Ssl::new(&ctx).unwrap().accept(host2).unwrap();
        let (_, reused2) = c2.join().unwrap().unwrap();
        assert!(!reused2);
        assert!(!s2.ssl().session_reused());
        verify_session_security(&s2).unwrap();
    }
}

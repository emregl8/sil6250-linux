// SPDX-License-Identifier: GPL-2.0
//! Userspace Petaic mailbox transport over /dev/sil6250.

use std::fs::{File, OpenOptions};
use std::num::NonZeroUsize;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use nix::sys::mman::{mmap, munmap, MapFlags, ProtFlags};

use crate::control::OperationControl;
use crate::proto::{
    build_frame, build_frame_ex, parse_frame, parse_rx_response, PETAIT_CMD_SET_PSK,
    PETAIT_OUTER_TYPE_STD,
};
use crate::secret::SecretBox;

// ---- ioctl definitions (sil6250_uapi.h) ------------------------------------

const SIL6250_IOCTL_MAGIC: u8 = 0x5C;
pub const SIL6250_LINE_WRITE_DONE: u32 = 0;
pub const SIL6250_LINE_READ_DONE: u32 = 1;

#[repr(C)]
struct SilGpio {
    line: u32,
    value: u32,
}

#[repr(C)]
struct SilWaitIrq {
    timeout_ms: u32,
    _pad: u32,
}

nix::ioctl_write_ptr!(sil6250_set_gpio, SIL6250_IOCTL_MAGIC, 0x01, SilGpio);
nix::ioctl_write_ptr!(sil6250_wait_irq_raw, SIL6250_IOCTL_MAGIC, 0x02, SilWaitIrq);
nix::ioctl_read!(sil6250_get_window_size, SIL6250_IOCTL_MAGIC, 0x03, u32);

// ---- constants -------------------------------------------------------------

pub const PETAIC_RX_OFFSET: usize = 0x200;
pub const PETAIC_READ_CHUNK_MAX: usize = 0xe00;
pub const PETAIC_TX_BUF_SIZE: usize = 0x200;

pub const PETAIC_XFER_READ_ONLY: u32 = 1 << 0;
pub const PETAIC_XFER_NO_IRQ: u32 = 1 << 1;
pub const PETAIC_XFER_DEFER_TX_CLEAR: u32 = 1 << 2;

const NOTIFY_HIGH_MS: u64 = 10;
const READ_POST_MS: u64 = 20;
const WAIT_IRQ_DEFAULT_MS: u32 = 500;
/// Upper bound for the RX-ready doorbell after an `xfer` request.
const XFER_IRQ_MS: u32 = 200;
/// Stale responses `xfer` consumes while waiting for its own.
const XFER_STALE_DRAIN: u32 = 4;
/// Doorbell wait before each `xfer` request for a response nobody consumed.
const XFER_PRE_DRAIN_MS: u32 = 10;
/// Doorbell wait per pending response in `drain_pending`.
const DRAIN_IRQ_MS: u32 = 30;
/// Most responses `drain_pending` discards.
const DRAIN_PENDING_MAX: u32 = 8;
const SLEEP_THRESHOLD: Duration = Duration::from_millis(100);

fn read_clock(clock: nix::libc::clockid_t) -> std::io::Result<Duration> {
    let mut ts = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { nix::libc::clock_gettime(clock, &mut ts) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return Err(std::io::Error::from_raw_os_error(nix::libc::EINVAL));
    }
    Ok(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

/// Time since boot, including time spent suspended.
pub fn since_boot() -> std::io::Result<Duration> {
    read_clock(nix::libc::CLOCK_BOOTTIME)
}

pub(crate) fn sleep_offset() -> std::io::Result<Duration> {
    let monotonic = read_clock(nix::libc::CLOCK_MONOTONIC)?;
    let boottime = since_boot()?;
    Ok(boottime.saturating_sub(monotonic))
}

pub(crate) fn slept_since(opened: Duration, current: Duration) -> bool {
    current.saturating_sub(opened) > SLEEP_THRESHOLD
}

fn is_psk_frame(frame: &[u8]) -> bool {
    matches!(frame.first(), Some(0xf0)) && frame.get(9) == Some(&PETAIT_CMD_SET_PSK)
        || matches!(frame.first(), Some(0x5a)) && frame.get(1) == Some(&PETAIT_CMD_SET_PSK)
}

fn lock_device_fd(fd: RawFd) -> std::io::Result<()> {
    if unsafe { nix::libc::flock(fd, nix::libc::LOCK_EX | nix::libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// ---- device ----------------------------------------------------------------

pub struct PetaicDev {
    file: File,
    window: std::ptr::NonNull<u8>,
    pub window_size: usize,
    seq: u8,
    control: OperationControl,
    opened_offset: Duration,
    pub verbose: bool,
    /// With `verbose`: dump whole frames instead of the first 32 bytes.
    /// Diagnostic tools only; far too noisy for the daemon's journal.
    pub dump_full: bool,
}

// SAFETY: PetaicDev is self-contained; callers ensure no concurrent access.
unsafe impl Send for PetaicDev {}

impl PetaicDev {
    pub fn open(path: &str) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.file_type().is_char_device() {
            return Err(std::io::Error::from_raw_os_error(nix::libc::ENOTTY));
        }
        let fd = file.as_raw_fd();
        lock_device_fd(fd)?;
        let opened_offset = sleep_offset()?;

        let sz = unsafe {
            let mut val: u32 = 0;
            sil6250_get_window_size(fd, &mut val)
                .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
            val
        };
        const MAX_WINDOW_SIZE: usize = 64 * 1024;
        let size = sz as usize;
        if size < PETAIC_RX_OFFSET + 8 || size > MAX_WINDOW_SIZE {
            return Err(std::io::Error::from_raw_os_error(nix::libc::EINVAL));
        }

        let window = unsafe {
            mmap(
                None,
                NonZeroUsize::new(size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &file,
                0,
            )
            .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?
        };
        let window = std::ptr::NonNull::new(window.as_ptr() as *mut u8)
            .ok_or_else(|| std::io::Error::from_raw_os_error(nix::libc::EINVAL))?;

        Ok(PetaicDev {
            file,
            window,
            window_size: size,
            seq: 0,
            control: OperationControl::default(),
            opened_offset,
            verbose: false,
            dump_full: false,
        })
    }

    pub fn set_control(&mut self, control: OperationControl) {
        self.control = control;
    }

    pub fn check_control(&self) -> std::io::Result<()> {
        self.control.check()?;
        if slept_since(self.opened_offset, sleep_offset()?) {
            return Err(std::io::Error::from_raw_os_error(nix::libc::ESTALE));
        }
        Ok(())
    }

    pub fn pause(&self, duration: Duration) -> std::io::Result<()> {
        let end = Instant::now() + duration;
        loop {
            self.check_control()?;
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            self.control
                .sleep(remaining.min(Duration::from_millis(50)))?;
        }
    }

    fn set_gpio(&self, line: u32, value: u32) -> std::io::Result<()> {
        let g = SilGpio { line, value };
        unsafe {
            sil6250_set_gpio(self.file.as_raw_fd(), &g)
                .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
        }
        Ok(())
    }

    pub fn strobe_write_done(&self) -> std::io::Result<()> {
        if self.verbose {
            eprintln!("[strobe write_done]");
        }
        self.check_control()?;
        self.set_gpio(SIL6250_LINE_WRITE_DONE, 1)?;
        let result = self.pause(Duration::from_millis(NOTIFY_HIGH_MS));
        self.set_gpio(SIL6250_LINE_WRITE_DONE, 0)?;
        result
    }

    pub fn strobe_read_done(&self) -> std::io::Result<()> {
        if self.verbose {
            eprintln!("[strobe read_done]");
        }
        self.check_control()?;
        self.set_gpio(SIL6250_LINE_READ_DONE, 1)?;
        let result = self.pause(Duration::from_millis(NOTIFY_HIGH_MS));
        self.set_gpio(SIL6250_LINE_READ_DONE, 0)?;
        result?;
        self.pause(Duration::from_millis(READ_POST_MS))
    }

    pub fn wait_irq(&self, timeout_ms: u32) -> std::io::Result<()> {
        let timeout = if timeout_ms == 0 {
            WAIT_IRQ_DEFAULT_MS
        } else {
            timeout_ms
        };
        self.check_control()?;
        self.control
            .wait_irq(Duration::from_millis(timeout as u64), |timeout_ms| {
                self.check_control()?;
                let w = SilWaitIrq {
                    timeout_ms,
                    _pad: 0,
                };
                let result = unsafe {
                    sil6250_wait_irq_raw(self.file.as_raw_fd(), &w)
                        .map(|_| ())
                        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
                };
                self.check_control()?;
                result
            })
    }

    /// Qword-aligned write into the TX region (+0x000).
    pub fn shm_write(&self, buf: &[u8]) -> std::io::Result<()> {
        if buf.len() % 8 != 0 || buf.len() > self.window_size {
            return Err(std::io::Error::from_raw_os_error(nix::libc::EINVAL));
        }
        self.check_control()?;
        let dst = self.window.as_ptr() as *mut u64;
        unsafe {
            for (i, chunk) in buf.chunks_exact(8).enumerate() {
                let v = u64::from_ne_bytes(chunk.try_into().unwrap());
                dst.add(i).write_volatile(v);
            }
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    /// Clear `len` qword-aligned bytes in the TX region without strobing write_done.
    pub fn clear_tx(&self, len: usize) {
        let clear_qwords = (len.min(self.window_size) & !7) / 8;
        let base = self.window.as_ptr();
        debug_assert_eq!(base as usize % std::mem::align_of::<u64>(), 0);
        unsafe {
            clear_qwords_volatile(base as *mut u64, clear_qwords);
        }
    }

    /// Acquire a scoped guard that wipes `len` bytes of the TX region on drop.
    pub fn tx_wipe_guard(&mut self, len: usize) -> TxWipeGuard<'_> {
        TxWipeGuard { dev: self, len }
    }

    /// Qword-aligned read from the RX region (+0x200).
    pub fn shm_read(&self, buf: &mut [u8]) -> std::io::Result<()> {
        if buf.len() % 8 != 0
            || PETAIC_RX_OFFSET
                .checked_add(buf.len())
                .is_none_or(|end| end > self.window_size)
        {
            return Err(std::io::Error::from_raw_os_error(nix::libc::EINVAL));
        }
        self.check_control()?;
        let src = unsafe { self.window.as_ptr().add(PETAIC_RX_OFFSET) } as *const u64;
        unsafe {
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            for (i, chunk) in buf.chunks_exact_mut(8).enumerate() {
                let v = src.add(i).read_volatile();
                chunk.copy_from_slice(&v.to_ne_bytes());
            }
        }
        Ok(())
    }

    /// Discard responses the EC staged before this session sent anything. The
    /// sensor MCU stays powered across reboots, so an unread response would
    /// otherwise keep the mailbox one response behind.
    pub fn drain_pending(&self) -> std::io::Result<u32> {
        self.drain_staged(DRAIN_IRQ_MS, DRAIN_PENDING_MAX)
    }

    /// Acknowledge and discard up to `max` staged responses, waiting `irq_ms`
    /// for each doorbell.
    fn drain_staged(&self, irq_ms: u32, max: u32) -> std::io::Result<u32> {
        let mut rx = Zeroizing::new([0u8; 64]);
        let mut drained = 0;
        while drained < max && self.response_staged(irq_ms)? {
            self.shm_read(&mut rx[..])?;
            if Self::dead_window(&rx[..]) {
                break;
            }
            if self.verbose {
                self.dump("RX-STALE", &rx[..32]);
            }
            self.strobe_read_done()?;
            drained += 1;
        }
        Ok(drained)
    }

    /// Whether the doorbell fires within `irq_ms`. Cancellation, sleep and an
    /// exhausted operation budget are errors, not a missing response.
    fn response_staged(&self, irq_ms: u32) -> std::io::Result<bool> {
        match self.wait_irq(irq_ms) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                self.check_control()?;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn dead_window(rx: &[u8]) -> bool {
        rx.len() >= 8 && rx[..8].iter().all(|&b| b == 0xff)
    }

    fn dump(&self, tag: &str, p: &[u8]) {
        if is_psk_frame(p) {
            eprintln!("{} [{}]: PSK frame redacted", tag, p.len());
            return;
        }
        if self.dump_full {
            eprintln!("{} [{}]:", tag, p.len());
            for row in p.chunks(32) {
                eprint!("   ");
                for b in row {
                    eprint!(" {:02x}", b);
                }
                eprintln!();
            }
            return;
        }
        let n = p.len().min(32);
        eprint!("{} [{}]:", tag, p.len());
        for b in &p[..n] {
            eprint!(" {:02x}", b);
        }
        eprintln!();
    }

    /// Standard command round-trip (cmd 0x1b/0x14/0x11 bring-up path).
    pub fn xfer(
        &mut self,
        cmd: u8,
        dir: u8,
        width: u8,
        tx_payload: &[u8],
        rx_buf: &mut [u8],
        expected_rx_len: usize,
        tries: u32,
        timeout_ms: u32,
    ) -> std::io::Result<usize> {
        if expected_rx_len > rx_buf.len() {
            return Err(std::io::Error::from_raw_os_error(nix::libc::EINVAL));
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let mut tx = Zeroizing::new([0u8; PETAIC_TX_BUF_SIZE]);
        let frame_len = build_frame(
            cmd, dir, width, tx_payload, expected_rx_len, seq, PETAIT_OUTER_TYPE_STD, &mut tx[..],
        )
        .map_err(|_| std::io::Error::from_raw_os_error(nix::libc::EINVAL))?;
        if self.verbose {
            self.dump("TX", &tx[..frame_len]);
        }

        let mut rx = Zeroizing::new([0u8; PETAIC_READ_CHUNK_MAX]);
        let _psk_tx_wipe = is_psk_frame(&tx[..frame_len]).then_some(TxClearGuard(self, frame_len));
        let tries = if tries == 0 { 1 } else { tries };
        let irq_ms = XFER_IRQ_MS.max(timeout_ms);
        let read_len = PETAIC_READ_CHUNK_MAX & !7;
        for _ in 0..tries {
            self.check_control()?;
            // Anything staged before the request was never consumed, such as
            // the second answer to a re-sent request. Accepting it would leave
            // the mailbox one response behind for good.
            self.drain_staged(XFER_PRE_DRAIN_MS, XFER_STALE_DRAIN)?;
            self.shm_write(&tx[..frame_len])?;
            self.strobe_write_done()?;
            // Read the window only while the doorbell says a response is
            // staged. After a timeout it still holds the previous response,
            // which carries the same command when polling.
            let deadline = Instant::now() + Duration::from_millis(irq_ms as u64);
            let mut stale = 0;
            while stale <= XFER_STALE_DRAIN {
                let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u32;
                if left == 0 || !self.response_staged(left)? {
                    break;
                }
                self.shm_read(&mut rx[..read_len])?;
                if self.verbose {
                    self.dump("RX", &rx[..48.min(read_len)]);
                }
                if Self::dead_window(&rx[..read_len]) {
                    break;
                }
                // Win-style success: OutputBuffer at offset 7 with verified length and checksum.
                if let Some(data) = parse_rx_response(&rx[..read_len], cmd, 0x04) {
                    if expected_rx_len > 0 && data.len() >= expected_rx_len {
                        self.strobe_read_done()?;
                        rx_buf[..expected_rx_len].copy_from_slice(&data[..expected_rx_len]);
                        return Ok(expected_rx_len);
                    }
                }
                if let Some(f) = parse_frame(&rx[..read_len]) {
                    if f.cmd == cmd && f.checksum_ok {
                        self.strobe_read_done()?;
                        let n = f.payload.len().min(rx_buf.len());
                        rx_buf[..n].copy_from_slice(&f.payload[..n]);
                        return Ok(n);
                    }
                }
                if self.verbose {
                    eprintln!("[xfer] stale response for cmd 0x{:02x} (want 0x{:02x}), draining", rx[1], cmd);
                }
                self.strobe_read_done()?;
                stale += 1;
            }
        }
        Err(std::io::Error::from_raw_os_error(nix::libc::ETIMEDOUT))
    }

    /// Raw secure-channel round-trip (TLS records, image bulk).
    /// Returns the number of bytes written into `rx_buf`.
    pub fn xfer_raw(
        &mut self,
        cmd: u8,
        dir: u8,
        width: u8,
        outer_type: u8,
        be32: u32,
        tx_payload: &[u8],
        rx_buf: &mut [u8],
        tries: u32,
        timeout_ms: u32,
        flags: u32,
    ) -> std::io::Result<usize> {
        let read_only = flags & PETAIC_XFER_READ_ONLY != 0;
        let read_len = (rx_buf.len().min(PETAIC_READ_CHUNK_MAX)) & !7;
        if read_len == 0 {
            return Err(std::io::Error::from_raw_os_error(nix::libc::EINVAL));
        }

        let mut tx = SecretBox::<[u8; PETAIC_TX_BUF_SIZE]>::zeroed_bytes()?;
        let frame_len = if !read_only {
            self.seq = self.seq.wrapping_add(1);
            let seq = self.seq;
            build_frame_ex(cmd, dir, width, tx_payload, be32, 0, seq, outer_type, &mut tx[..])
                .map_err(|_| std::io::Error::from_raw_os_error(nix::libc::EINVAL))?
        } else {
            0
        };
        if self.verbose && !read_only {
            self.dump("TX-RAW", &tx[..frame_len]);
        }

        let mut rx = Zeroizing::new([0u8; PETAIC_READ_CHUNK_MAX]);
        let _psk_tx_wipe = ((flags & PETAIC_XFER_DEFER_TX_CLEAR) == 0
            && !read_only
            && is_psk_frame(&tx[..frame_len]))
        .then_some(TxClearGuard(self, frame_len));
        let tries = if tries == 0 { 1 } else { tries };
        for _ in 0..tries {
            self.check_control()?;
            if read_only {
                match self.wait_irq(timeout_ms) {
                    Ok(()) => {}
                    Err(e) if e.raw_os_error() == Some(nix::libc::ETIMEDOUT) => continue,
                    Err(e) => return Err(e),
                }
                self.shm_read(&mut rx[..read_len])?;
                if Self::dead_window(&rx[..read_len]) {
                    continue;
                }
                if self.verbose {
                    self.dump("RX-RAW(ro)", &rx[..read_len]);
                }
                self.strobe_read_done()?;
                rx_buf[..read_len].copy_from_slice(&rx[..read_len]);
                return Ok(read_len);
            }

            self.shm_write(&tx[..frame_len])?;
            self.strobe_write_done()?;

            if flags & PETAIC_XFER_NO_IRQ != 0 {
                self.pause(Duration::from_millis(if timeout_ms == 0 { 10 } else { timeout_ms as u64 }))?;
            } else {
                match self.wait_irq(timeout_ms) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::TimedOut => continue,
                    Err(error) => return Err(error),
                }
            }

            self.shm_read(&mut rx[..read_len])?;
            if Self::dead_window(&rx[..read_len]) {
                continue;
            }
            if self.verbose {
                self.dump("RX-RAW", &rx[..read_len]);
            }
            self.strobe_read_done()?;
            rx_buf[..read_len].copy_from_slice(&rx[..read_len]);
            return Ok(read_len);
        }
        Err(std::io::Error::from_raw_os_error(nix::libc::ETIMEDOUT))
    }
}

impl Drop for PetaicDev {
    fn drop(&mut self) {
        self.clear_tx(PETAIC_TX_BUF_SIZE);
        unsafe {
            let _ = munmap(
                std::ptr::NonNull::new(self.window.as_ptr() as *mut _).unwrap(),
                self.window_size,
            );
        }
    }
}

unsafe fn clear_qwords_volatile(dst: *mut u64, qwords: usize) {
    for i in 0..qwords {
        dst.add(i).write_volatile(0u64);
    }
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
}

struct TxClearGuard<'a>(&'a PetaicDev, usize);

impl Drop for TxClearGuard<'_> {
    fn drop(&mut self) {
        self.0.clear_tx(self.1);
    }
}

/// RAII guard that wipes `len` bytes of TX MMIO SRAM when dropped.
pub struct TxWipeGuard<'a> {
    dev: &'a mut PetaicDev,
    len: usize,
}

impl std::ops::Deref for TxWipeGuard<'_> {
    type Target = PetaicDev;
    fn deref(&self) -> &Self::Target {
        self.dev
    }
}

impl std::ops::DerefMut for TxWipeGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.dev
    }
}

impl Drop for TxWipeGuard<'_> {
    fn drop(&mut self) {
        self.dev.clear_tx(self.len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_offset_changes_only_after_threshold() {
        let baseline = Duration::from_secs(4);
        assert!(!slept_since(baseline, baseline));
        assert!(!slept_since(baseline, baseline + SLEEP_THRESHOLD));
        assert!(slept_since(
            baseline,
            baseline + SLEEP_THRESHOLD + Duration::from_millis(1)
        ));
    }

    #[test]
    fn sleep_offset_is_stable_while_awake() {
        let baseline = sleep_offset().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(!slept_since(baseline, sleep_offset().unwrap()));
    }

    #[test]
    fn provisioning_frames_are_redacted_in_both_directions() {
        let (be32, payload) = crate::psk::set_psk_args(&crate::psk::WINDOWS_BLOB);
        let mut frame = [0; PETAIC_TX_BUF_SIZE];
        let n = build_frame_ex(PETAIT_CMD_SET_PSK, crate::psk::SET_PSK_DIR,
            crate::psk::SET_PSK_WIDTH, &payload, be32, 0, 1,
            crate::psk::SET_PSK_OUTER, &mut frame).unwrap();
        assert!(is_psk_frame(&frame[..n]));
        assert!(is_psk_frame(&[0x5a, PETAIT_CMD_SET_PSK, 0x04]));
        for length in 0..10 {
            assert!(!is_psk_frame(&frame[..length]));
        }
        frame[9] = crate::proto::PETAIT_CMD_TLS_DATA;
        assert!(!is_psk_frame(&frame[..n]));
    }

    #[test]
    fn open_rejects_regular_file_and_symlink() {
        let pid = std::process::id();
        let regular = std::env::temp_dir().join(format!("sil6250-test-regular-{pid}"));
        let link = std::env::temp_dir().join(format!("sil6250-test-symlink-{pid}"));
        let _ = std::fs::remove_file(&regular);
        let _ = std::fs::remove_file(&link);
        std::fs::write(&regular, b"").unwrap();
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();

        let err_reg = PetaicDev::open(regular.to_str().unwrap()).err().unwrap();
        assert_eq!(err_reg.raw_os_error(), Some(nix::libc::ENOTTY));
        let err_link = PetaicDev::open(link.to_str().unwrap()).err().unwrap();
        assert_eq!(err_link.raw_os_error(), Some(nix::libc::ELOOP));

        let _ = std::fs::remove_file(&regular);
        let _ = std::fs::remove_file(&link);
    }

    #[test]
    fn exclusive_device_lock_prevents_concurrent_access() {
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("sil6250-test-flock-{pid}"));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"").unwrap();

        let f1 = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let f2 = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        lock_device_fd(f1.as_raw_fd()).unwrap();
        let err = lock_device_fd(f2.as_raw_fd()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        drop(f1);
        lock_device_fd(f2.as_raw_fd()).unwrap();
        drop(f2);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn clear_qwords_volatile_wipes_tx_prefix_only() {
        let mut buf = [0xaaaa_aaaa_aaaa_aaaa_u64; 8];
        unsafe {
            clear_qwords_volatile(buf.as_mut_ptr(), 5);
        }
        assert!(buf[..5].iter().all(|&q| q == 0));
        assert!(buf[5..].iter().all(|&q| q == 0xaaaa_aaaa_aaaa_aaaa));
    }
}

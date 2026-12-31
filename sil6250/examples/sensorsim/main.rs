// SPDX-License-Identifier: GPL-2.0
//! Sensor model for the simulated mailbox in tests/vm. Answers the mailbox
//! commands, runs the sensor side of the TLS-PSK session, and returns images
//! of synthetic fingers. Faults are switched on per run to reproduce hardware
//! behaviour that cannot be triggered on demand.
//!
//!   sensorsim selftest
//!   sensorsim run DEVICE FINGER_FILE [fault=value ...]
//!
//! FINGER_FILE holds `none`, `<seed>` (held down) or `tap <seed>`.
//!
//! Faults:
//!   delay=MS          response latency (default 3)
//!   blind=poa|stuck   cmd 0x11 reports no finger until an image request, or
//!                     (poa) until 180 s after boot
//!   blind_wakes=N     image requests needed to end the blind mode (default 1)
//!   sleep_blind=1     blind again after every suspend
//!   sleep_silent=MS   no answers for this long after resume
//!   stale=N           N unread poll answers staged at power-up
//!   drop=N            swallow every Nth request

mod finger;

use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use finger::{empty, Finger, Rng};
use openssl::ssl::{Ssl, SslContext, SslMethod, SslStream, SslVersion};
use sil6250::proto::checksum;
use sil6250::{psk, Features, Frame, IMG_SIZE};

const EVENT_LEN: usize = 8 + 0x200;
const WRITE_DONE: u32 = 1;
const FIRST_RECORD: usize = 3080;
const POA_TIMEOUT: Duration = Duration::from_secs(180);

fn clock(id: nix::libc::clockid_t) -> Duration {
    let mut ts = nix::libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { nix::libc::clock_gettime(id, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

fn since_boot() -> Duration {
    clock(nix::libc::CLOCK_BOOTTIME)
}

fn slept() -> Duration {
    since_boot().saturating_sub(clock(nix::libc::CLOCK_MONOTONIC))
}

fn response(cmd: u8, op: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x5a, cmd, op, data.len() as u8, (data.len() >> 8) as u8, 0, 0];
    out.extend_from_slice(data);
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&checksum(&out).to_le_bytes());
    out
}

#[derive(Default, Debug)]
struct Pipe {
    from_host: VecDeque<u8>,
    to_host: Vec<u8>,
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.from_host.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.from_host.read(buf)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.to_host.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Session {
    tls: SslStream<Pipe>,
    ready: bool,
}

impl Session {
    fn new(key: [u8; psk::PSK_LEN]) -> Self {
        let mut b = SslContext::builder(SslMethod::tls_client()).unwrap();
        b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        b.set_cipher_list("PSK-AES256-GCM-SHA384").unwrap();
        b.set_psk_client_callback(move |_, _, identity, secret| {
            let id = psk::identity(&key);
            identity[..id.len()].copy_from_slice(&id);
            identity[id.len()] = 0;
            secret[..key.len()].copy_from_slice(&key);
            Ok(key.len())
        });
        let tls = SslStream::new(Ssl::new(&b.build()).unwrap(), Pipe::default()).unwrap();
        let mut session = Session { tls, ready: false };
        session.advance();
        session
    }

    fn advance(&mut self) {
        if self.ready {
            return;
        }
        match self.tls.connect() {
            Ok(()) => {
                self.ready = true;
                println!("tls: session up");
            }
            Err(e) if e.code() == openssl::ssl::ErrorCode::WANT_READ => {}
            Err(e) => println!("tls: handshake failed: {e}"),
        }
    }

    fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        self.tls.write_all(plain).unwrap();
        std::mem::take(&mut self.tls.get_mut().to_host)
    }
}

struct Faults(HashMap<String, String>);

impl Faults {
    fn number(&self, name: &str, default: u64) -> u64 {
        self.0.get(name).map_or(default, |v| v.parse().expect("numeric fault value"))
    }
    fn is(&self, name: &str, value: &str) -> bool {
        self.0.get(name).is_some_and(|v| v == value)
    }
}

struct Touch {
    file: String,
    fingers: HashMap<u64, Finger>,
    noise: Rng,
    placement: u64,
    down: Option<u64>,
}

impl Touch {
    fn update(&mut self) -> Option<u64> {
        let text = std::fs::read_to_string(&self.file).unwrap_or_default();
        let words: Vec<&str> = text.split_whitespace().collect();
        let now = match words[..] {
            [seed] => seed.parse().ok(),
            ["tap", seed] if clock(nix::libc::CLOCK_MONOTONIC).as_millis() % 1600 < 900 => seed.parse().ok(),
            _ => None,
        };
        if now != self.down {
            self.placement += 1;
            self.down = now;
        }
        now
    }

    fn image(&mut self) -> [u8; IMG_SIZE] {
        match self.update() {
            Some(seed) => {
                let finger = self.fingers.entry(seed).or_insert_with(|| Finger::new(seed));
                let mut placement = Rng::new(seed * 7919 + self.placement * 104_729 + 13);
                for _ in 0..8 {
                    placement.unit();
                }
                finger.press(&mut placement, &mut self.noise)
            }
            None => empty(&mut self.noise),
        }
    }
}

struct Sensor {
    faults: Faults,
    queue: VecDeque<(Instant, Vec<u8>)>,
    key: Option<[u8; psk::PSK_LEN]>,
    session: Option<Session>,
    image: bool,
    touch: Touch,
    blind_wakes: u64,
    poa: bool,
    silent_until: Option<Instant>,
    slept: Duration,
    requests: u64,
    last_state: Option<u8>,
}

impl Sensor {
    fn blind(&self) -> bool {
        self.blind_wakes > 0 && !(self.poa && since_boot() > POA_TIMEOUT)
    }

    fn push(&mut self, data: Vec<u8>) {
        let delay = Duration::from_millis(self.faults.number("delay", 3));
        self.queue.push_back((Instant::now() + delay, data));
    }

    fn notice_sleep(&mut self) {
        let now = slept();
        if now.saturating_sub(self.slept) < Duration::from_millis(100) {
            return;
        }
        println!("resume: session and queue lost");
        self.slept = now;
        self.session = None;
        self.key = None;
        self.image = false;
        self.queue.clear();
        if self.faults.is("sleep_blind", "1") {
            self.blind_wakes = self.faults.number("blind_wakes", 1);
            self.poa = false;
        }
        let silent = self.faults.number("sleep_silent", 0);
        self.silent_until = Some(Instant::now() + Duration::from_millis(silent));
    }

    fn send_stream(&mut self) {
        let Some(session) = &mut self.session else { return };
        let out = std::mem::take(&mut session.tls.get_mut().to_host);
        for chunk in out.chunks(256) {
            self.push(response(0x22, 0x04, chunk));
        }
    }

    fn request(&mut self, tx: &[u8]) {
        self.requests += 1;
        let every = self.faults.number("drop", 0);
        if self.silent_until.is_some_and(|until| Instant::now() < until)
            || (every > 0 && self.requests % every == 0)
        {
            println!("cmd {:02x}: ignored", tx[9]);
            return;
        }
        if tx[0] != 0xf0 || tx[8] != 0x5a {
            println!("malformed request {:02x?}", &tx[..16]);
            return;
        }
        let (cmd, width) = (tx[9], tx[11] as usize);
        match cmd {
            0x00 => {
                let data = &tx[15..15 + width];
                if let Some(session) = &mut self.session {
                    session.tls.get_mut().from_host.extend(data);
                    session.advance();
                }
                self.push(response(0x00, 0x06, &[0xaa]));
                self.send_stream();
            }
            0x11 => {
                let down = self.touch.update().is_some();
                let state = (down && !self.blind()) as u8;
                if self.last_state != Some(state) {
                    println!("poll: state={state} finger={down} blind={}", self.blind());
                    self.last_state = Some(state);
                }
                self.push(response(cmd, 0x04, &[state]));
            }
            0x20 => self.push(response(cmd, 0x04, &[0x20; 128])),
            0x22 => {
                self.push(response(cmd, 0x04, &[1]));
                match self.key {
                    Some(key) => self.session = Some(Session::new(key)),
                    None => println!("tls requested without a key"),
                }
                self.send_stream();
            }
            0x27 => {
                let blob: [u8; psk::PSK_BLOB_LEN] = tx[15..15 + psk::PSK_BLOB_LEN].try_into().unwrap();
                self.key = Some(psk::unwrap(&blob).1);
                self.session = None;
                self.push(response(cmd, 0x06, &[0xaa]));
            }
            0x28 => {
                let id = self.key.map_or([0; psk::KEY_ID_LEN], |key| psk::key_id_data(&key));
                self.push(response(cmd, 0x04, &id));
            }
            0x37 => {
                if self.blind() {
                    self.blind_wakes -= 1;
                    println!("image request while blind, {} more to wake", self.blind_wakes);
                }
                self.image = true;
                self.push(response(cmd, 0x06, &[0xaa]));
            }
            0x38 => {
                let ready = self.session.as_ref().is_some_and(|s| s.ready);
                if !ready || !std::mem::take(&mut self.image) {
                    self.push(response(cmd, 0x06, &[0]));
                    return;
                }
                let mut plain = self.touch.image().to_vec();
                plain.extend_from_slice(&checksum(&plain).to_le_bytes());
                let session = self.session.as_mut().unwrap();
                let records = [session.seal(&plain[..FIRST_RECORD]), session.seal(&plain[FIRST_RECORD..])];
                println!("image: finger={:?}", self.touch.down);
                for record in records {
                    self.push(response(cmd, 0x04, &record));
                }
            }
            _ => self.push(response(cmd, 0x06, &[0xaa])),
        }
    }
}

fn run(device: &str, finger_file: &str, faults: Faults) -> io::Result<()> {
    let mut dev = OpenOptions::new().read(true).write(true).open(device)?;
    let blind = faults.0.contains_key("blind");
    let mut sensor = Sensor {
        blind_wakes: if blind { faults.number("blind_wakes", 1) } else { 0 },
        poa: faults.is("blind", "poa"),
        queue: VecDeque::new(),
        key: None,
        session: None,
        image: false,
        touch: Touch {
            file: finger_file.into(),
            fingers: HashMap::from([1, 2].map(|seed| (seed, Finger::new(seed)))),
            noise: Rng::new(since_boot().as_nanos() as u64),
            placement: since_boot().as_nanos() as u64 % 100_000,
            down: None,
        },
        silent_until: None,
        slept: slept(),
        requests: 0,
        last_state: None,
        faults,
    };
    for _ in 0..sensor.faults.number("stale", 0) {
        sensor.push(response(0x11, 0x04, &[0]));
    }
    println!("sensor ready");
    let mut staged = false;
    let mut event = [0u8; EVENT_LEN];
    loop {
        sensor.notice_sleep();
        loop {
            match dev.read(&mut event) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
            if u32::from_ne_bytes(event[..4].try_into().unwrap()) == WRITE_DONE {
                let tx = event[8..].to_vec();
                sensor.request(&tx);
            } else {
                staged = false;
            }
        }
        let now = Instant::now();
        let mut wait = Duration::from_millis(200);
        if !staged {
            if let Some((at, _)) = sensor.queue.front() {
                if *at <= now {
                    let (_, data) = sensor.queue.pop_front().unwrap();
                    dev.write_all(&data)?;
                    staged = true;
                } else {
                    wait = *at - now;
                }
            }
        }
        let mut fd = nix::libc::pollfd { fd: dev.as_raw_fd(), events: nix::libc::POLLIN, revents: 0 };
        unsafe { nix::libc::poll(&mut fd, 1, wait.as_millis() as i32 + 1) };
    }
}

fn selftest() -> ExitCode {
    let mut noise = Rng::new(99);
    let mut touch = |finger: &Finger, n: u64| {
        let mut placement = Rng::new(n * 104_729 + 13);
        for _ in 0..8 {
            placement.unit();
        }
        Frame::from_raw(&finger.press(&mut placement, &mut noise))
    };
    let fingers = [1, 2, 3].map(Finger::new);
    let gallery: Vec<Features> = (0..15).map(|n| sil6250::sift::extract(&touch(&fingers[0], n))).collect();
    let mut ok = true;
    for (index, finger) in fingers.iter().enumerate() {
        let scores: Vec<i32> = (100..130)
            .map(|n| sil6250::sift::verify(&sil6250::sift::extract(&touch(finger, n)), &gallery))
            .collect();
        let accepted = scores.iter().filter(|&&s| s >= 5).count();
        let quality = touch(finger, 7).quality();
        println!("finger {}: accepted {accepted}/30 quality {quality:.2} scores {scores:?}", index + 1);
        ok &= if index == 0 { accepted >= 27 } else { accepted == 0 } && quality > 0.52;
    }
    println!("empty sensor quality {:.2}", Frame::from_raw(&empty(&mut noise)).quality());
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["selftest"] => selftest(),
        ["run", device, finger, ref faults @ ..] => {
            let faults = faults
                .iter()
                .map(|f| f.split_once('=').expect("fault=value"))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            match run(device, finger, Faults(faults)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("sensorsim: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: sensorsim selftest | run DEVICE FINGER_FILE [fault=value ...]");
            ExitCode::FAILURE
        }
    }
}

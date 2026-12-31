// SPDX-License-Identifier: GPL-2.0
//! Finger-detect diagnostic: tells a blind finger poll (cmd 0x11) apart from a
//! broken image path, and checks whether an image request revives the poll.
//! Prints statistics only; no image is stored. Stop fprintd first.
//!
//!   sudo fingerdiag [DEVPATH]
//!
//! Exit: 0 finger detected, 3 no finger seen at all, 4 images show a finger
//! but the poll stays blind, 1 device error.

use std::process::ExitCode;
use std::thread::sleep;
use std::time::{Duration, Instant};

use sil6250::{Engine, Frame, IMG_SIZE};
use zeroize::Zeroizing;

fn image(engine: &mut Engine, label: &str) -> Option<(f32, f64)> {
    let mut img = Zeroizing::new([0u8; IMG_SIZE]);
    let start = Instant::now();
    if let Err(error) = engine.capture_frame_nodetect(&mut img) {
        println!("  image {label}: ERROR {error} ({} ms)", start.elapsed().as_millis());
        return None;
    }
    let mean = img.iter().map(|&p| p as f64).sum::<f64>() / IMG_SIZE as f64;
    let var = img.iter().map(|&p| (p as f64 - mean).powi(2)).sum::<f64>() / IMG_SIZE as f64;
    let quality = Frame::from_raw(&img).quality();
    println!(
        "  image {label}: quality={quality:.3} mean={mean:.1} stddev={:.1} ({} ms)",
        var.sqrt(),
        start.elapsed().as_millis()
    );
    Some((quality, var.sqrt()))
}

fn poll(engine: &mut Engine, seconds: u64) -> u32 {
    let start = Instant::now();
    let (mut up, mut down, mut other, mut silent) = (0u32, 0u32, 0u32, 0u32);
    while start.elapsed() < Duration::from_secs(seconds) {
        match engine.poll_state() {
            Some(0) => up += 1,
            Some(1) => down += 1,
            Some(_) => other += 1,
            None => silent += 1,
        }
        sleep(Duration::from_millis(20));
    }
    println!("  poll: no_finger={up} finger={down} other={other} silent={silent}");
    down
}

fn say(message: &str) {
    println!("\n\x1b[1m>>> {message}\x1b[0m");
}

fn main() -> ExitCode {
    let path = std::env::args().nth(1).unwrap_or_else(|| "/dev/sil6250".into());
    let mut engine = match Engine::open(&path) {
        Ok(engine) => engine,
        Err(error) => {
            println!("open failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    println!("staged={:?} firmware={:?}", engine.drain_pending(), engine.firmware_version());

    say("Keep your finger OFF the reader (4 s)");
    sleep(Duration::from_secs(2));
    image(&mut engine, "without finger");

    say("Place your finger on the reader and HOLD it (about 15 s)");
    sleep(Duration::from_secs(4));
    println!("  state before image: {:?}", engine.poll_state());
    let mut finger_image = false;
    for _ in 0..3 {
        finger_image |= image(&mut engine, "with finger").is_some_and(|(quality, _)| quality >= 0.45);
        println!("  state after image: {:?}", engine.poll_state());
    }
    let held = poll(&mut engine, 4);

    say("Lift it, then tap repeatedly (12 s)");
    let tapped = poll(&mut engine, 12);

    println!("\n  finger_image={finger_image} held={held} tapped={tapped}");
    if held + tapped > 0 {
        ExitCode::SUCCESS
    } else if finger_image {
        ExitCode::from(4)
    } else {
        ExitCode::from(3)
    }
}

// SPDX-License-Identifier: LGPL-2.1-or-later

use std::ffi::{c_char, c_void, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::time::Duration;
use zeroize::Zeroizing;

use sil6250::secret::SecretBox;
use sil6250::sift::{match_features, MAX_KPTS};
use sil6250::{Engine, Features, Frame, PskMode, IMG_SIZE};

const MAX_FEATURES: usize = 64;
const MAX_GALLERY_BYTES: usize = 2 * 1024 * 1024;

struct Gallery(Vec<Features>);
struct Probe(Features);

fn ffi_guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

fn parse_psk_mode_for_env(at_secure: bool, value: Option<&str>) -> Option<PskMode> {
    if at_secure {
        // Never accept an environment downgrade across a privilege boundary.
        return Some(PskMode::Provision);
    }
    value.map_or(Some(PskMode::default()), |mode| mode.parse().ok())
}

#[cfg(test)]
fn parse_psk_mode(value: Option<&str>) -> Option<PskMode> {
    parse_psk_mode_for_env(false, value)
}

fn resolve_psk_mode() -> Option<PskMode> {
    #[cfg(target_os = "linux")]
    let at_secure = unsafe { libc::getauxval(libc::AT_SECURE) } != 0;
    #[cfg(not(target_os = "linux"))]
    let at_secure = false;

    if at_secure {
        return parse_psk_mode_for_env(true, None);
    }
    match std::env::var("SIL6250_PSK_MODE") {
        Ok(value) => parse_psk_mode_for_env(false, Some(&value)),
        Err(std::env::VarError::NotPresent) => parse_psk_mode_for_env(false, None),
        Err(std::env::VarError::NotUnicode(_)) => None,
    }
}

#[no_mangle]
unsafe extern "C" fn sil6250_engine_new(path: *const c_char) -> *mut Engine {
    ffi_guard(ptr::null_mut(), || {
        if path.is_null() {
            return ptr::null_mut();
        }
        let Ok(path) = CStr::from_ptr(path).to_str() else {
            return ptr::null_mut();
        };
        let Some(mode) = resolve_psk_mode() else {
            return ptr::null_mut();
        };
        let Ok(mut engine) = Engine::open(path) else {
            return ptr::null_mut();
        };
        if engine.set_key(Some("shiba")).is_err() {
            return ptr::null_mut();
        }
        engine.set_psk_mode(mode);
        engine.set_record_attempts(false);
        Box::into_raw(Box::new(engine))
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_engine_free(engine: *mut Engine) {
    ffi_guard((), || {
        if !engine.is_null() {
            drop(Box::from_raw(engine));
        }
    });
}

type Cancelled = unsafe extern "C" fn(*mut c_void) -> i32;

#[derive(Clone, Copy)]
struct SendUserData(*mut c_void);

// SAFETY: `user_data` is only passed back to the caller-supplied `cancelled`
// callback on the thread driving the engine; the C API contract requires the
// callback and pointer to be valid for that lifetime.
unsafe impl Send for SendUserData {}
unsafe impl Sync for SendUserData {}

#[no_mangle]
unsafe extern "C" fn sil6250_engine_set_control(
    engine: *mut Engine,
    timeout_ms: u32,
    cancelled: Option<Cancelled>,
    user_data: *mut c_void,
) -> bool {
    ffi_guard(false, || {
        if engine.is_null() || timeout_ms == 0 {
            return false;
        }
        let user_data = SendUserData(user_data);
        let control = sil6250::control::OperationControl::new(
            Duration::from_millis(timeout_ms as u64),
            move || {
                let data = user_data;
                cancelled.is_some_and(|callback| callback(data.0) != 0)
            },
        );
        (*engine).set_control(control);
        true
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_engine_capture(
    engine: *mut Engine,
    timeout_ms: u32,
    raw: *mut u8,
    raw_len: usize,
) -> i32 {
    ffi_guard(-1, || {
        if engine.is_null() || raw.is_null() || raw_len != IMG_SIZE {
            return -1;
        }
        let Ok(mut stage) = SecretBox::<[u8; IMG_SIZE]>::zeroed_bytes() else {
            return -1;
        };
        match (*engine).capture_frame_into(&mut stage, timeout_ms) {
            Ok(()) => {
                ptr::copy_nonoverlapping(stage.as_ptr(), raw, IMG_SIZE);
                1
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => 0,
            Err(e) if e.raw_os_error() == Some(libc::ESTALE) => -2,
            Err(_) => -1,
        }
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_engine_wait_lift(engine: *mut Engine, timeout_ms: u32) -> bool {
    ffi_guard(false, || {
        !engine.is_null() && (*engine).wait_finger_up(timeout_ms)
    })
}

fn frame_from_slice(raw: &[u8]) -> Option<Frame> {
    let raw: &[u8; IMG_SIZE] = raw.try_into().ok()?;
    Some(Frame::from_raw(raw))
}

#[no_mangle]
unsafe extern "C" fn sil6250_frame_quality(raw: *const u8, raw_len: usize) -> f32 {
    ffi_guard(-1.0, || {
        if raw.is_null() || raw_len != IMG_SIZE {
            return -1.0;
        }
        frame_from_slice(std::slice::from_raw_parts(raw, raw_len))
            .map(|frame| frame.quality())
            .unwrap_or(-1.0)
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_frame_ncc(
    raw: *const u8,
    reference: *const u8,
    raw_len: usize,
) -> f32 {
    ffi_guard(-1.0, || {
        if raw.is_null() || reference.is_null() || raw_len != IMG_SIZE {
            return -1.0;
        }
        let Some(probe) = frame_from_slice(std::slice::from_raw_parts(raw, raw_len)) else {
            return -1.0;
        };
        let Some(reference) = frame_from_slice(std::slice::from_raw_parts(reference, raw_len))
        else {
            return -1.0;
        };
        probe.ncc_vs(&reference, 14, 1200)
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_frame_extract(
    raw: *const u8,
    raw_len: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    ffi_guard(-1, || {
        if raw.is_null() || output.is_null() || raw_len != IMG_SIZE {
            return -1;
        }
        let Some(frame) = frame_from_slice(std::slice::from_raw_parts(raw, raw_len)) else {
            return -1;
        };
        let bytes = Zeroizing::new(Features::extract(&frame).serialize());
        if bytes.len() > capacity {
            return -1;
        }
        let Ok(written) = isize::try_from(bytes.len()) else {
            return -1;
        };
        ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        written
    })
}

fn parse_gallery(gallery: &[u8]) -> Option<Vec<Features>> {
    if gallery.len() > MAX_GALLERY_BYTES {
        return None;
    }
    let mut off = 0usize;
    let mut features = Vec::new();
    while off < gallery.len() {
        if features.len() == MAX_FEATURES {
            return None;
        }
        let end = off.checked_add(4).filter(|&end| end <= gallery.len())?;
        let len = u32::from_le_bytes(gallery[off..end].try_into().ok()?) as usize;
        off = end;
        let end = off.checked_add(len).filter(|&end| end <= gallery.len())?;
        features.push(Features::deserialize(&gallery[off..end])?);
        off = end;
    }
    if features.is_empty() {
        return None;
    }
    Some(features)
}

#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub fn gallery(data: &[u8]) {
        let handle = unsafe { super::sil6250_gallery_new(data.as_ptr(), data.len()) };
        assert_eq!(!handle.is_null(), super::parse_gallery(data).is_some());
        if !handle.is_null() {
            let raw = [0x5au8; super::IMG_SIZE];
            let probe = unsafe { super::sil6250_probe_new(raw.as_ptr(), raw.len()) };
            assert!(!probe.is_null());
            let score = unsafe { super::sil6250_probe_score(probe, handle) };
            let matched = unsafe { super::sil6250_probe_matches(probe, handle, 5) };
            assert!((0..=super::MAX_KPTS as i32).contains(&score));
            assert_eq!(matched, i32::from(score >= 5));
            unsafe { super::sil6250_probe_free(probe) };
        }
        unsafe { super::sil6250_gallery_free(handle) };
        if let Some(gallery) = super::parse_gallery(data) {
            assert!(!gallery.is_empty() && gallery.len() <= super::MAX_FEATURES);
            for feature in gallery {
                assert!(super::Features::deserialize(&feature.serialize()).is_some());
            }
        }
    }
}

#[cfg(test)]
fn gallery_score(probe: &Features, gallery: &[u8]) -> Option<i32> {
    Some(probe.verify_against(&parse_gallery(gallery)?))
}

fn prepared_match(probe: &Features, gallery: &[Features], threshold: i32) -> i32 {
    if !(1..=MAX_KPTS as i32).contains(&threshold) {
        return -1;
    }
    // Evaluate every template in the gallery without short-circuiting so
    // verification latency does not reveal which enrolled stage matched.
    let mut matched = false;
    for reference in gallery {
        matched |= match_features(probe, reference) >= threshold;
    }
    i32::from(matched)
}

#[no_mangle]
unsafe extern "C" fn sil6250_gallery_new(data: *const u8, len: usize) -> *mut Gallery {
    ffi_guard(ptr::null_mut(), || {
        if data.is_null() || len == 0 || len > MAX_GALLERY_BYTES {
            return ptr::null_mut();
        }
        parse_gallery(std::slice::from_raw_parts(data, len))
            .map(|features| Box::into_raw(Box::new(Gallery(features))))
            .unwrap_or(ptr::null_mut())
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_gallery_free(gallery: *mut Gallery) {
    ffi_guard((), || {
        if !gallery.is_null() {
            drop(Box::from_raw(gallery));
        }
    });
}

#[no_mangle]
unsafe extern "C" fn sil6250_probe_new(raw: *const u8, len: usize) -> *mut Probe {
    ffi_guard(ptr::null_mut(), || {
        if raw.is_null() || len != IMG_SIZE {
            return ptr::null_mut();
        }
        frame_from_slice(std::slice::from_raw_parts(raw, len))
            .map(|frame| Box::into_raw(Box::new(Probe(Features::extract(&frame)))))
            .unwrap_or(ptr::null_mut())
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_probe_free(probe: *mut Probe) {
    ffi_guard((), || {
        if !probe.is_null() {
            drop(Box::from_raw(probe));
        }
    });
}

#[no_mangle]
unsafe extern "C" fn sil6250_probe_matches(
    probe: *const Probe,
    gallery: *const Gallery,
    threshold: i32,
) -> i32 {
    ffi_guard(-1, || {
        if probe.is_null() || gallery.is_null() {
            return -1;
        }
        prepared_match(&(*probe).0, &(*gallery).0, threshold)
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_probe_score(
    probe: *const Probe,
    gallery: *const Gallery,
) -> i32 {
    ffi_guard(-1, || {
        if probe.is_null() || gallery.is_null() {
            return -1;
        }
        (*probe).0.verify_against(&(*gallery).0)
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_gallery_valid(gallery: *const u8, gallery_len: usize) -> bool {
    ffi_guard(false, || {
        if gallery.is_null() || gallery_len == 0 || gallery_len > MAX_GALLERY_BYTES {
            return false;
        }
        parse_gallery(std::slice::from_raw_parts(gallery, gallery_len)).is_some()
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_frame_score(
    raw: *const u8,
    raw_len: usize,
    gallery: *const u8,
    gallery_len: usize,
) -> i32 {
    ffi_guard(-1, || {
        if raw.is_null()
            || gallery.is_null()
            || raw_len != IMG_SIZE
            || gallery_len == 0
            || gallery_len > MAX_GALLERY_BYTES
        {
            return -1;
        }
        let Some(gallery) = parse_gallery(std::slice::from_raw_parts(gallery, gallery_len)) else {
            return -1;
        };
        let Some(frame) = frame_from_slice(std::slice::from_raw_parts(raw, raw_len)) else {
            return -1;
        };
        let probe = Features::extract(&frame);
        probe.verify_against(&gallery)
    })
}

#[no_mangle]
unsafe extern "C" fn sil6250_frame_matches(
    raw: *const u8,
    raw_len: usize,
    gallery: *const u8,
    gallery_len: usize,
    threshold: i32,
) -> i32 {
    ffi_guard(-1, || {
        if raw.is_null()
            || gallery.is_null()
            || raw_len != IMG_SIZE
            || gallery_len == 0
            || gallery_len > MAX_GALLERY_BYTES
            || !(1..=MAX_KPTS as i32).contains(&threshold)
        {
            return -1;
        }
        let Some(gallery) = parse_gallery(std::slice::from_raw_parts(gallery, gallery_len)) else {
            return -1;
        };
        let Some(frame) = frame_from_slice(std::slice::from_raw_parts(raw, raw_len)) else {
            return -1;
        };
        let probe = Features::extract(&frame);
        prepared_match(&probe, &gallery, threshold)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sil6250::sift::{Keypoint, DESC_DIM};

    #[test]
    fn psk_configuration_requires_provisioning_by_default() {
        assert_eq!(parse_psk_mode(None), Some(PskMode::Provision));
        for (name, expected) in [
            ("auto", PskMode::Auto),
            ("provision", PskMode::Provision),
            ("replay", PskMode::Replay),
            ("legacy", PskMode::Legacy),
        ] {
            assert_eq!(parse_psk_mode(Some(name)), Some(expected));
        }
        assert_eq!(parse_psk_mode(Some("")), None);
        assert_eq!(parse_psk_mode(Some("unknown")), None);
        for downgraded in [Some("legacy"), Some("replay"), Some("auto"), Some("invalid"), None] {
            assert_eq!(parse_psk_mode_for_env(true, downgraded), Some(PskMode::Provision));
        }
    }

    fn gallery_entry() -> Vec<u8> {
        let features = Features {
            kp: vec![Keypoint {
                x: 10.0,
                y: 12.0,
                scale: 1.0,
                ori: 0.0,
                resp: 1.0,
                desc: [0.0; DESC_DIM],
            }],
        };
        let bytes = features.serialize();
        let mut entry = Vec::from((bytes.len() as u32).to_le_bytes());
        entry.extend(bytes);
        entry
    }

    #[test]
    fn malformed_gallery_is_rejected() {
        let probe = Features::extract(&Frame::from_raw(&[0; IMG_SIZE]));
        assert!(gallery_score(&probe, &[255, 255, 255, 255]).is_none());
        assert!(gallery_score(&probe, &[]).is_none());
    }

    #[test]
    fn valid_gallery_can_be_scored() {
        let raw = [128; IMG_SIZE];
        let probe = Features::extract(&Frame::from_raw(&raw));
        let data = probe.serialize();
        let mut gallery = Vec::from((data.len() as u32).to_le_bytes());
        gallery.extend(data);
        assert!(gallery_score(&probe, &gallery).is_some());
        assert!(unsafe { sil6250_gallery_valid(gallery.as_ptr(), gallery.len()) });
        assert!(!unsafe { sil6250_gallery_valid(std::ptr::null(), gallery.len()) });
    }

    #[test]
    fn truncated_gallery_entries_are_rejected() {
        let gallery = gallery_entry();
        assert!(parse_gallery(&gallery).is_some());
        for end in 0..gallery.len() {
            assert!(parse_gallery(&gallery[..end]).is_none(), "prefix {end}");
        }
        let mut trailing = gallery;
        trailing.push(0);
        assert!(parse_gallery(&trailing).is_none());
    }

    #[test]
    fn non_finite_feature_fields_are_rejected() {
        let gallery = gallery_entry();
        for field in 0..5 + DESC_DIM {
            let mut malformed = gallery.clone();
            let start = 4 + 12 + field * 4;
            malformed[start..start + 4].copy_from_slice(&f32::NAN.to_le_bytes());
            assert!(parse_gallery(&malformed).is_none(), "field {field}");
        }
    }

    #[test]
    fn gallery_limits_are_enforced() {
        let empty = Features { kp: Vec::new() }.serialize();
        let mut entry = Vec::from((empty.len() as u32).to_le_bytes());
        entry.extend(empty);
        assert!(parse_gallery(&entry.repeat(MAX_FEATURES)).is_some());
        assert!(parse_gallery(&entry.repeat(MAX_FEATURES + 1)).is_none());
        assert!(parse_gallery(&vec![0; MAX_GALLERY_BYTES + 1]).is_none());
        let byte = 0u8;
        assert!(!unsafe { sil6250_gallery_valid(&byte, MAX_GALLERY_BYTES + 1) });
    }

    #[test]
    fn ffi_rejects_null_and_wrong_sized_inputs() {
        let raw = [0u8; IMG_SIZE];
        let gallery = gallery_entry();
        let mut output = [0xa5u8; 4];
        unsafe {
            assert!(sil6250_engine_new(ptr::null()).is_null());
            sil6250_engine_free(ptr::null_mut());
            assert!(!sil6250_engine_set_control(
                ptr::null_mut(),
                1000,
                None,
                ptr::null_mut()
            ));
            sil6250_gallery_free(ptr::null_mut());
            sil6250_probe_free(ptr::null_mut());
            assert!(sil6250_gallery_new(ptr::null(), 0).is_null());
            assert!(sil6250_probe_new(ptr::null(), IMG_SIZE).is_null());
            assert_eq!(sil6250_probe_matches(ptr::null(), ptr::null(), 5), -1);
            assert_eq!(sil6250_probe_score(ptr::null(), ptr::null()), -1);
            assert_eq!(
                sil6250_engine_capture(ptr::null_mut(), 1, output.as_mut_ptr(), 4),
                -1
            );
            assert!(!sil6250_engine_wait_lift(ptr::null_mut(), 1));
            assert_eq!(sil6250_frame_quality(ptr::null(), IMG_SIZE), -1.0);
            assert_eq!(sil6250_frame_quality(raw.as_ptr(), IMG_SIZE - 1), -1.0);
            assert_eq!(sil6250_frame_ncc(raw.as_ptr(), ptr::null(), IMG_SIZE), -1.0);
            assert_eq!(
                sil6250_frame_extract(raw.as_ptr(), IMG_SIZE, output.as_mut_ptr(), 0),
                -1
            );
            assert_eq!(output, [0xa5; 4]);
            assert_eq!(
                sil6250_frame_score(ptr::null(), IMG_SIZE, gallery.as_ptr(), gallery.len()),
                -1
            );
            assert_eq!(
                sil6250_frame_score(raw.as_ptr(), IMG_SIZE, ptr::null(), 0),
                -1
            );
        }
    }

    #[test]
    fn threshold_matching_rejects_invalid_data_before_accepting() {
        let mut state = 0x1234_5678u32;
        let raw: [u8; IMG_SIZE] = std::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        });
        let features = Features::extract(&Frame::from_raw(&raw));
        assert!(!features.kp.is_empty());
        let data = features.serialize();
        let mut gallery = Vec::from((data.len() as u32).to_le_bytes());
        gallery.extend(data);
        unsafe {
            let score =
                sil6250_frame_score(raw.as_ptr(), raw.len(), gallery.as_ptr(), gallery.len());
            let prepared = sil6250_gallery_new(gallery.as_ptr(), gallery.len());
            let prepared_probe = sil6250_probe_new(raw.as_ptr(), raw.len());
            assert!(!prepared.is_null() && !prepared_probe.is_null());
            assert_eq!(sil6250_probe_score(prepared_probe, prepared), score);
            assert_eq!(sil6250_probe_score(prepared_probe, ptr::null()), -1);
            assert_eq!(sil6250_probe_score(ptr::null(), prepared), -1);
            for threshold in 1..=MAX_KPTS as i32 {
                assert_eq!(
                    sil6250_probe_matches(prepared_probe, prepared, threshold),
                    i32::from(score >= threshold)
                );
                assert_eq!(
                    sil6250_frame_matches(
                        raw.as_ptr(),
                        raw.len(),
                        gallery.as_ptr(),
                        gallery.len(),
                        threshold
                    ),
                    i32::from(score >= threshold)
                );
            }
            for threshold in [0, -1, MAX_KPTS as i32 + 1] {
                assert_eq!(
                    sil6250_frame_matches(
                        raw.as_ptr(),
                        raw.len(),
                        gallery.as_ptr(),
                        gallery.len(),
                        threshold
                    ),
                    -1
                );
            }
            sil6250_gallery_free(prepared);
            sil6250_probe_free(prepared_probe);
            gallery.push(0);
            assert!(sil6250_gallery_new(gallery.as_ptr(), gallery.len()).is_null());
            assert_eq!(
                sil6250_frame_score(raw.as_ptr(), raw.len(), gallery.as_ptr(), gallery.len()),
                -1
            );
            assert_eq!(
                sil6250_frame_matches(raw.as_ptr(), raw.len(), gallery.as_ptr(), gallery.len(), 1),
                -1
            );
            assert_eq!(
                sil6250_frame_matches(ptr::null(), raw.len(), gallery.as_ptr(), gallery.len(), 1),
                -1
            );
            assert_eq!(
                sil6250_frame_matches(raw.as_ptr(), raw.len(), ptr::null(), 0, 1),
                -1
            );
        }
    }

    #[test]
    fn prepared_match_matches_at_any_gallery_position() {
        let mut state = 0x1234_5678u32;
        let raw: [u8; IMG_SIZE] = std::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        });
        let probe = Features::extract(&Frame::from_raw(&raw));
        let copy = |f: &Features| Features { kp: f.kp.clone() };
        let empty = Features { kp: Vec::new() };
        assert_eq!(prepared_match(&probe, &[copy(&probe), copy(&empty)], 5), 1);
        assert_eq!(prepared_match(&probe, &[copy(&empty), copy(&probe)], 5), 1);
        assert_eq!(prepared_match(&probe, &[copy(&empty), empty], 5), 0);
    }

    #[test]
    fn ffi_guard_contains_panics() {
        assert_eq!(ffi_guard(-1, || -> i32 { panic!("boom") }), -1);
        assert_eq!(ffi_guard(0, || 42), 42);
    }

    #[test]
    fn arbitrary_gallery_bytes_do_not_panic() {
        let mut state = 0x1234_5678u32;
        for len in 0..1024 {
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect();
            let _ = parse_gallery(&bytes);
        }
    }
}

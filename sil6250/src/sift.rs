// SPDX-License-Identifier: GPL-2.0
//! SIFT-based keypoint descriptor matcher for the SIL6250 64×80 sensor.
//!
//! Algorithm:
//!   1. Multi-scale Harris keypoint detection + NMS, top-200 by response.
//!   2. Per-keypoint dominant orientation (36-bin gradient histogram).
//!   3. SIFT-128 descriptor (4×4 spatial × 8 orientation, trilinear,
//!      unit-norm + 0.2-clamp + renorm).
//!   4. Nearest-neighbour + Lowe ratio test → tentative correspondences.
//!   5. Pairwise geometric consistency clique → inlier count (the score).
//!
//! Accept fingerprint match when `ps_verify` returns ≥ 5 inliers.

use std::f32::consts::PI;
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

use crate::matcher::{Frame, PM_H, PM_N, PM_W};

pub const MAX_KPTS: usize = 200;
pub const DESC_DIM: usize = 128;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct Keypoint {
    pub desc: [f32; DESC_DIM],
    pub x: f32,
    pub y: f32,
    pub scale: f32,
    pub ori: f32,
    pub resp: f32,
}

impl Zeroize for Keypoint {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.scale.zeroize();
        self.ori.zeroize();
        self.resp.zeroize();
        self.desc.zeroize();
    }
}

pub struct Features {
    pub kp: Vec<Keypoint>,
}

impl Drop for Features {
    fn drop(&mut self) {
        self.kp.zeroize();
    }
}

impl Features {
    fn new() -> Self {
        Features { kp: Vec::with_capacity(MAX_KPTS) }
    }

    /// Serialize features to a compact binary representation.
    ///
    /// Format:
    ///   - magic: b"SILF" (4 bytes)
    ///   - version: 1 (1 byte)
    ///   - reserved: 3 zero bytes
    ///   - keypoint count as u32 LE (4 bytes)
    ///   - keypoint data: x, y, scale, ori, resp (5 x f32 LE) + desc (128 x f32 LE)
    pub fn serialize(&self) -> Vec<u8> {
        const KP_BYTES: usize = 5 * 4 + DESC_DIM * 4;
        let mut out = Vec::with_capacity(12 + self.kp.len() * KP_BYTES);
        out.extend_from_slice(b"SILF");
        out.push(1u8); // version
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&(self.kp.len() as u32).to_le_bytes());
        for kp in &self.kp {
            out.extend_from_slice(&kp.x.to_le_bytes());
            out.extend_from_slice(&kp.y.to_le_bytes());
            out.extend_from_slice(&kp.scale.to_le_bytes());
            out.extend_from_slice(&kp.ori.to_le_bytes());
            out.extend_from_slice(&kp.resp.to_le_bytes());
            for &d in &kp.desc {
                out.extend_from_slice(&d.to_le_bytes());
            }
        }
        out
    }

    /// Deserialize features from `bytes`. Returns `None` if the data is malformed
    /// or the format version is unsupported.
    pub fn deserialize(bytes: &[u8]) -> Option<Self> {
        const KP_BYTES: usize = 5 * 4 + DESC_DIM * 4;
        if bytes.len() < 12 {
            return None;
        }
        if &bytes[0..4] != b"SILF" {
            return None;
        }
        if bytes[4] != 1 {
            return None;
        }
        if bytes[5..8] != [0, 0, 0] {
            return None;
        }
        let n = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
        if n > MAX_KPTS {
            return None;
        }
        if bytes.len() != 12 + n * KP_BYTES {
            return None;
        }

        let mut kp = Zeroizing::new(Vec::with_capacity(n));
        let mut off = 12;
        for _ in 0..n {
            let x = f32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
            off += 4;
            let y = f32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
            off += 4;
            let scale = f32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
            off += 4;
            let ori = f32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
            off += 4;
            let resp = f32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
            off += 4;
            let mut desc = Zeroizing::new([0.0f32; DESC_DIM]);
            let mut desc_norm2 = 0.0f32;
            let mut desc_valid = true;
            for i in 0..DESC_DIM {
                let v = f32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
                off += 4;
                if !v.is_finite() || !(-1.001..=1.001).contains(&v) {
                    desc_valid = false;
                } else {
                    desc_norm2 += v * v;
                }
                desc[i] = v;
            }
            if !x.is_finite()
                || !y.is_finite()
                || !scale.is_finite()
                || !ori.is_finite()
                || !resp.is_finite()
                || !(0.0..PM_W as f32).contains(&x)
                || !(0.0..PM_H as f32).contains(&y)
                || !(0.0 < scale && scale <= 64.0)
                || resp < 0.0
                || !(-std::f32::consts::TAU..=std::f32::consts::TAU).contains(&ori)
                || !desc_valid
                || desc_norm2 > 1.05
            {
                return None;
            }
            let ori = ori.rem_euclid(std::f32::consts::TAU);
            kp.push(Keypoint {
                x,
                y,
                scale,
                ori,
                resp,
                desc: *desc,
            });
        }
        Some(Features { kp: std::mem::take(&mut *kp) })
    }
}

#[cfg(test)]
mod serialization_tests {
    use super::*;

    #[test]
    fn rejects_non_finite_feature_values() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"SILF");
        bytes.extend_from_slice(&[1, 0, 0, 0]);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&f32::NAN.to_le_bytes());
        bytes.extend_from_slice(&1.0f32.to_le_bytes());
        bytes.extend_from_slice(&1.0f32.to_le_bytes());
        bytes.extend_from_slice(&0.0f32.to_le_bytes());
        bytes.extend_from_slice(&1.0f32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; DESC_DIM * 4]);
        assert!(Features::deserialize(&bytes).is_none());
    }

    #[test]
    fn rejects_extreme_finite_orientation() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"SILF");
        bytes.extend_from_slice(&[1, 0, 0, 0]);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&1.0f32.to_le_bytes());
        bytes.extend_from_slice(&1.0f32.to_le_bytes());
        bytes.extend_from_slice(&1.0f32.to_le_bytes());
        bytes.extend_from_slice(&1e30f32.to_le_bytes());
        bytes.extend_from_slice(&1.0f32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; DESC_DIM * 4]);
        assert!(Features::deserialize(&bytes).is_none());
    }

    #[test]
    fn rejects_nonzero_reserved_header_bytes() {
        let mut bytes = Features { kp: Vec::new() }.serialize();
        assert!(Features::deserialize(&bytes).is_some());
        for idx in 5..8 {
            bytes[idx] = 1;
            assert!(Features::deserialize(&bytes).is_none());
            bytes[idx] = 0;
        }
    }

    #[test]
    fn wraps_extreme_finite_angles_without_looping() {
        let wrapped = ang_wrap(1e30);
        assert!((-PI..=PI).contains(&wrapped));
    }

    #[test]
    fn rejects_out_of_range_scale_response_and_descriptors() {
        let make = |scale: f32, resp: f32, fill: f32| {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(b"SILF");
            bytes.extend_from_slice(&[1, 0, 0, 0]);
            bytes.extend_from_slice(&1u32.to_le_bytes());
            bytes.extend_from_slice(&10.0f32.to_le_bytes());
            bytes.extend_from_slice(&10.0f32.to_le_bytes());
            bytes.extend_from_slice(&scale.to_le_bytes());
            bytes.extend_from_slice(&0.0f32.to_le_bytes());
            bytes.extend_from_slice(&resp.to_le_bytes());
            for _ in 0..DESC_DIM {
                bytes.extend_from_slice(&fill.to_le_bytes());
            }
            bytes
        };
        assert!(Features::deserialize(&make(1.5, 1.0, 0.0)).is_some());
        assert!(Features::deserialize(&make(65.0, 1.0, 0.0)).is_none());
        assert!(Features::deserialize(&make(1.5, -0.1, 0.0)).is_none());
        assert!(Features::deserialize(&make(1.5, 1.0, 1e30)).is_none());
        assert!(Features::deserialize(&make(1.5, 1.0, 0.5)).is_none());
    }
}

// ---- Gaussian blur (zero-clamped border) -----------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn gaussian_blur_avx2(
    inp: &[f32; PM_N],
    out: &mut [f32; PM_N],
    tmp: &mut [f32; PM_N],
    k: &[f32; 64],
    r: usize,
    klen: usize,
) {
    use std::arch::x86_64::*;

    const _: () = assert!(PM_W == 64);

    // Horizontal pass: pad row borders once, then accumulate all 64 pixels in 8 YMM registers.
    let mut padded = Zeroizing::new([0.0f32; PM_W + 64]);
    for y in 0..PM_H {
        let src = &inp[y * PM_W..(y + 1) * PM_W];
        padded[..r].fill(src[0]);
        padded[r..r + PM_W].copy_from_slice(src);
        padded[r + PM_W..r + PM_W + r].fill(src[PM_W - 1]);
        let mut a0 = _mm256_setzero_ps();
        let mut a1 = _mm256_setzero_ps();
        let mut a2 = _mm256_setzero_ps();
        let mut a3 = _mm256_setzero_ps();
        let mut a4 = _mm256_setzero_ps();
        let mut a5 = _mm256_setzero_ps();
        let mut a6 = _mm256_setzero_ps();
        let mut a7 = _mm256_setzero_ps();
        let base = padded.as_ptr();
        for i in 0..klen {
            let kv = _mm256_set1_ps(k[i]);
            let p = base.add(i);
            // Separate mul + add (no FMA) preserves exact IEEE-754 parity with scalar.
            a0 = _mm256_add_ps(a0, _mm256_mul_ps(kv, _mm256_loadu_ps(p)));
            a1 = _mm256_add_ps(a1, _mm256_mul_ps(kv, _mm256_loadu_ps(p.add(8))));
            a2 = _mm256_add_ps(a2, _mm256_mul_ps(kv, _mm256_loadu_ps(p.add(16))));
            a3 = _mm256_add_ps(a3, _mm256_mul_ps(kv, _mm256_loadu_ps(p.add(24))));
            a4 = _mm256_add_ps(a4, _mm256_mul_ps(kv, _mm256_loadu_ps(p.add(32))));
            a5 = _mm256_add_ps(a5, _mm256_mul_ps(kv, _mm256_loadu_ps(p.add(40))));
            a6 = _mm256_add_ps(a6, _mm256_mul_ps(kv, _mm256_loadu_ps(p.add(48))));
            a7 = _mm256_add_ps(a7, _mm256_mul_ps(kv, _mm256_loadu_ps(p.add(56))));
        }
        let dst = tmp.as_mut_ptr().add(y * PM_W);
        _mm256_storeu_ps(dst, a0);
        _mm256_storeu_ps(dst.add(8), a1);
        _mm256_storeu_ps(dst.add(16), a2);
        _mm256_storeu_ps(dst.add(24), a3);
        _mm256_storeu_ps(dst.add(32), a4);
        _mm256_storeu_ps(dst.add(40), a5);
        _mm256_storeu_ps(dst.add(48), a6);
        _mm256_storeu_ps(dst.add(56), a7);
    }

    // Vertical pass: keep an entire 64-float row in 8 YMM registers across klen taps.
    for y in 0..PM_H {
        let mut a0 = _mm256_setzero_ps();
        let mut a1 = _mm256_setzero_ps();
        let mut a2 = _mm256_setzero_ps();
        let mut a3 = _mm256_setzero_ps();
        let mut a4 = _mm256_setzero_ps();
        let mut a5 = _mm256_setzero_ps();
        let mut a6 = _mm256_setzero_ps();
        let mut a7 = _mm256_setzero_ps();
        for i in 0..klen {
            let kv = _mm256_set1_ps(k[i]);
            let yi = (y as i32 + i as i32 - r as i32).clamp(0, PM_H as i32 - 1) as usize;
            let row = tmp.as_ptr().add(yi * PM_W);
            a0 = _mm256_add_ps(a0, _mm256_mul_ps(kv, _mm256_loadu_ps(row)));
            a1 = _mm256_add_ps(a1, _mm256_mul_ps(kv, _mm256_loadu_ps(row.add(8))));
            a2 = _mm256_add_ps(a2, _mm256_mul_ps(kv, _mm256_loadu_ps(row.add(16))));
            a3 = _mm256_add_ps(a3, _mm256_mul_ps(kv, _mm256_loadu_ps(row.add(24))));
            a4 = _mm256_add_ps(a4, _mm256_mul_ps(kv, _mm256_loadu_ps(row.add(32))));
            a5 = _mm256_add_ps(a5, _mm256_mul_ps(kv, _mm256_loadu_ps(row.add(40))));
            a6 = _mm256_add_ps(a6, _mm256_mul_ps(kv, _mm256_loadu_ps(row.add(48))));
            a7 = _mm256_add_ps(a7, _mm256_mul_ps(kv, _mm256_loadu_ps(row.add(56))));
        }
        let dst = out.as_mut_ptr().add(y * PM_W);
        _mm256_storeu_ps(dst, a0);
        _mm256_storeu_ps(dst.add(8), a1);
        _mm256_storeu_ps(dst.add(16), a2);
        _mm256_storeu_ps(dst.add(24), a3);
        _mm256_storeu_ps(dst.add(32), a4);
        _mm256_storeu_ps(dst.add(40), a5);
        _mm256_storeu_ps(dst.add(48), a6);
        _mm256_storeu_ps(dst.add(56), a7);
    }
}

fn gaussian_blur_scalar(
    inp: &[f32; PM_N],
    out: &mut [f32; PM_N],
    tmp: &mut [f32; PM_N],
    k: &[f32; 64],
    r: usize,
    klen: usize,
) {
    // Horizontal pass: separate interior (no border clamping) from edges.
    for y in 0..PM_H {
        let src = &inp[y * PM_W..(y + 1) * PM_W];
        let dst = &mut tmp[y * PM_W..(y + 1) * PM_W];
        let left_end = r.min(PM_W);
        for x in 0..left_end {
            let mut s = 0.0f32;
            for i in 0..klen {
                let xi = (x as i32 + i as i32 - r as i32).clamp(0, PM_W as i32 - 1) as usize;
                s += k[i] * src[xi];
            }
            dst[x] = s;
        }
        let right_start = PM_W.saturating_sub(r).max(left_end);
        if left_end < right_start {
            let interior = &mut dst[left_end..right_start];
            interior.fill(0.0);
            for i in 0..klen {
                let ki = k[i];
                let shifted = &src[left_end - r + i..right_start - r + i];
                for (d, &s) in interior.iter_mut().zip(shifted.iter()) {
                    *d += ki * s;
                }
            }
        }
        for x in right_start..PM_W {
            let mut s = 0.0f32;
            for i in 0..klen {
                let xi = (x as i32 + i as i32 - r as i32).clamp(0, PM_W as i32 - 1) as usize;
                s += k[i] * src[xi];
            }
            dst[x] = s;
        }
    }
    // Vertical pass: sequential row-wise accumulation for SIMD vectorization.
    for y in 0..PM_H {
        let dst = &mut out[y * PM_W..(y + 1) * PM_W];
        dst.fill(0.0);
        for i in 0..klen {
            let ki = k[i];
            let yi = (y as i32 + i as i32 - r as i32).clamp(0, PM_H as i32 - 1) as usize;
            let src = &tmp[yi * PM_W..(yi + 1) * PM_W];
            for x in 0..PM_W {
                dst[x] += ki * src[x];
            }
        }
    }
}

fn gaussian_blur_kernel(sigma: f32) -> ([f32; 64], usize, usize) {
    let r = (3.0f32 * sigma + 0.5) as usize;
    let r = r.clamp(1, 31);
    let klen = 2 * r + 1;
    let mut k = [0f32; 64];
    let mut ksum = 0.0f32;
    for i in 0..klen {
        let x = (i as f32 - r as f32) / sigma;
        k[i] = (-0.5 * x * x).exp();
        ksum += k[i];
    }
    for i in 0..klen {
        k[i] /= ksum;
    }
    (k, r, klen)
}

fn gaussian_blur_with_tmp(
    inp: &[f32; PM_N],
    out: &mut [f32; PM_N],
    tmp: &mut [f32; PM_N],
    sigma: f32,
) {
    let (k, r, klen) = gaussian_blur_kernel(sigma);

    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        unsafe {
            gaussian_blur_avx2(inp, out, tmp, &k, r, klen);
        }
        return;
    }

    gaussian_blur_scalar(inp, out, tmp, &k, r, klen);
}

// ---- Gradient (central difference) -----------------------------------------

fn gradients(img: &[f32; PM_N], gx: &mut [f32; PM_N], gy: &mut [f32; PM_N]) {
    for y in 0..PM_H {
        let row = &img[y * PM_W..(y + 1) * PM_W];
        let row_u = &img[y.saturating_sub(1) * PM_W..(y.saturating_sub(1) + 1) * PM_W];
        let yd = (y + 1).min(PM_H - 1);
        let row_d = &img[yd * PM_W..(yd + 1) * PM_W];
        let gxr = &mut gx[y * PM_W..(y + 1) * PM_W];
        let gyr = &mut gy[y * PM_W..(y + 1) * PM_W];

        gxr[0] = 0.5 * (row[1] - row[0]);
        for x in 1..PM_W - 1 {
            gxr[x] = 0.5 * (row[x + 1] - row[x - 1]);
        }
        gxr[PM_W - 1] = 0.5 * (row[PM_W - 1] - row[PM_W - 2]);

        for x in 0..PM_W {
            gyr[x] = 0.5 * (row_d[x] - row_u[x]);
        }
    }
}

// ---- Harris keypoint detection ---------------------------------------------

const HARRIS_K: f32 = 0.04;
const NMS_RADIUS: i32 = 1;
const EDGE: usize = 3;
const RESP_FRAC: f32 = 0.0006;

#[derive(Clone, Copy)]
struct Candidate {
    x: f32,
    y: f32,
    scale: f32,
    resp: f32,
}

impl Zeroize for Candidate {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.scale.zeroize();
        self.resp.zeroize();
    }
}

struct ExtractScratch {
    tmp: [f32; PM_N],
    sm: [f32; PM_N],
    gx: [f32; PM_N],
    gy: [f32; PM_N],
    a: [f32; PM_N],
    b: [f32; PM_N],
    c: [f32; PM_N],
    resp: [f32; PM_N],
    ori_bin: [u8; PM_N],
}

impl ExtractScratch {
    fn new() -> Self {
        Self {
            tmp: [0.0; PM_N],
            sm: [0.0; PM_N],
            gx: [0.0; PM_N],
            gy: [0.0; PM_N],
            a: [0.0; PM_N],
            b: [0.0; PM_N],
            c: [0.0; PM_N],
            resp: [0.0; PM_N],
            ori_bin: [0; PM_N],
        }
    }
}

impl Drop for ExtractScratch {
    fn drop(&mut self) {
        self.tmp.zeroize();
        self.sm.zeroize();
        self.gx.zeroize();
        self.gy.zeroize();
        self.a.zeroize();
        self.b.zeroize();
        self.c.zeroize();
        self.resp.zeroize();
        self.ori_bin.zeroize();
    }
}

fn detect_scale(
    img: &[f32; PM_N],
    sigma: f32,
    cand: &mut Vec<Candidate>,
    cap: usize,
    ws: &mut ExtractScratch,
) {
    gaussian_blur_with_tmp(img, &mut ws.sm, &mut ws.tmp, sigma);
    gradients(&ws.sm, &mut ws.gx, &mut ws.gy);

    for i in 0..PM_N {
        ws.a[i] = ws.gx[i] * ws.gx[i];
        ws.b[i] = ws.gx[i] * ws.gy[i];
        ws.c[i] = ws.gy[i] * ws.gy[i];
    }

    // Reuse sm/gx/gy as smoothed structure-tensor buffers (ta/tb/tc).
    gaussian_blur_with_tmp(&ws.a, &mut ws.sm, &mut ws.tmp, 1.5 * sigma);
    gaussian_blur_with_tmp(&ws.b, &mut ws.gx, &mut ws.tmp, 1.5 * sigma);
    gaussian_blur_with_tmp(&ws.c, &mut ws.gy, &mut ws.tmp, 1.5 * sigma);

    let mut maxr = 0.0f32;
    for i in 0..PM_N {
        let det = ws.sm[i] * ws.gy[i] - ws.gx[i] * ws.gx[i];
        let tr = ws.sm[i] + ws.gy[i];
        ws.resp[i] = det - HARRIS_K * tr * tr;
        if ws.resp[i] > maxr {
            maxr = ws.resp[i];
        }
    }
    if maxr <= 0.0 {
        return;
    }
    let thresh = RESP_FRAC * maxr;
    let resp = &ws.resp;

    for y in EDGE..PM_H - EDGE {
        'next_x: for x in EDGE..PM_W - EDGE {
            let r = resp[y * PM_W + x];
            if r < thresh {
                continue;
            }
            // 3×3 non-maximum suppression.
            for dy in -1i32..=1 {
                for dx in -1i32..=1 {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    if resp[((y as i32 + dy) as usize) * PM_W + (x as i32 + dx) as usize] > r {
                        continue 'next_x;
                    }
                }
            }
            if cand.len() < cap {
                cand.push(Candidate { x: x as f32, y: y as f32, scale: sigma, resp: r });
            }
        }
    }
}

fn spatial_nms(cand: &mut [Candidate], out: &mut [Candidate]) -> usize {
    // Sort descending by response.
    cand.sort_unstable_by(|a, b| b.resp.partial_cmp(&a.resp).unwrap_or(std::cmp::Ordering::Equal));
    let mut kept = 0usize;
    'next: for i in 0..cand.len() {
        if kept >= out.len() {
            break;
        }
        let ci = cand[i];
        for j in 0..kept {
            let dx = ci.x - out[j].x;
            let dy = ci.y - out[j].y;
            if dx * dx + dy * dy < (NMS_RADIUS * NMS_RADIUS) as f32 {
                continue 'next;
            }
        }
        out[kept] = ci;
        kept += 1;
    }
    kept
}

// ---- Dominant orientation --------------------------------------------------

const ORI_BINS: usize = 36;
const ORI_MAX_D2: usize = 2 * 12 * 12; // radius <= 12 for max scale 3.0

struct OriLut {
    scale: f32,
    radius: i32,
    weights: [f32; ORI_MAX_D2 + 1],
}

impl OriLut {
    fn new(scale: f32) -> Self {
        let radius = (4.0 * scale + 0.5) as i32;
        let sig = 1.5 * scale;
        let expden = 2.0 * sig * sig;
        let max_d2 = (2 * radius * radius) as usize;
        let mut weights = [0.0f32; ORI_MAX_D2 + 1];
        for (d2, slot) in weights.iter_mut().enumerate().take(max_d2.min(ORI_MAX_D2) + 1) {
            *slot = (-(d2 as f32) / expden).exp();
        }
        Self { scale, radius, weights }
    }
}

fn dominant_orientation(
    mag_img: &[f32; PM_N],
    ori_bin: &[u8; PM_N],
    cx: f32,
    cy: f32,
    scale: f32,
    luts: &[OriLut],
) -> f32 {
    let mut hist = Zeroizing::new([0f32; ORI_BINS]);
    let lut = luts.iter().find(|l| l.scale == scale);
    let radius = lut.map_or((4.0 * scale + 0.5) as i32, |l| l.radius);
    let sig = 1.5 * scale;
    let expden = 2.0 * sig * sig;
    let xi = (cx + 0.5) as i32;
    let yi = (cy + 0.5) as i32;
    let dy_min = (-radius).max(-yi);
    let dy_max = radius.min(PM_H as i32 - 1 - yi);
    let dx_min = (-radius).max(-xi);
    let dx_max = radius.min(PM_W as i32 - 1 - xi);

    if let Some(l) = lut {
        let weights = &l.weights;
        for dy in dy_min..=dy_max {
            let row = (yi + dy) as usize * PM_W;
            let mag_row = &mag_img[row..row + PM_W];
            let bin_row = &ori_bin[row..row + PM_W];
            let dy2 = dy * dy;
            for dx in dx_min..=dx_max {
                let col = (xi + dx) as usize;
                let d2 = ((dx * dx + dy2) as usize).min(ORI_MAX_D2);
                let bin = (bin_row[col] as usize).min(ORI_BINS - 1);
                hist[bin] += weights[d2] * mag_row[col];
            }
        }
    } else {
        for dy in dy_min..=dy_max {
            let row = (yi + dy) as usize * PM_W;
            let mag_row = &mag_img[row..row + PM_W];
            let bin_row = &ori_bin[row..row + PM_W];
            let dy2 = dy * dy;
            for dx in dx_min..=dx_max {
                let col = (xi + dx) as usize;
                let d2 = (dx * dx + dy2) as usize;
                let w = (-(d2 as f32) / expden).exp();
                let bin = (bin_row[col] as usize).min(ORI_BINS - 1);
                hist[bin] += w * mag_row[col];
            }
        }
    }

    // Smooth once (circular 3-tap).
    let mut sm = Zeroizing::new([0f32; ORI_BINS]);
    for i in 0..ORI_BINS {
        let l = (i + ORI_BINS - 1) % ORI_BINS;
        let r = (i + 1) % ORI_BINS;
        sm[i] = 0.25 * hist[l] + 0.5 * hist[i] + 0.25 * hist[r];
    }

    let peak = sm
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(i, _)| i)
        .unwrap_or(0);

    let l = (peak + ORI_BINS - 1) % ORI_BINS;
    let r = (peak + 1) % ORI_BINS;
    let denom = sm[l] - 2.0 * sm[peak] + sm[r];
    let off = if denom != 0.0 { 0.5 * (sm[l] - sm[r]) / denom } else { 0.0 };
    (peak as f32 + off) / ORI_BINS as f32 * 2.0 * PI
}

// ---- SIFT-128 descriptor ---------------------------------------------------

const PS_D: usize = 4; // spatial cells per axis
const PS_OBINS: usize = 8;
const PS_MAGFAC: f32 = 3.0;
const _: () = assert!(PS_OBINS == 8);

#[inline(always)]
fn floor_cell_scalar(v: f32) -> i32 {
    if v < 0.0 { -1 } else { v as i32 }
}

#[inline(always)]
fn trunc_bin_scalar(v: f32) -> i32 {
    v as i32
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn floor_cell_avx2(v: f32) -> i32 {
    use std::arch::x86_64::*;
    let s = _mm_set_ss(v);
    _mm_cvttss_si32(_mm_floor_ss(s, s))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn trunc_bin_avx2(v: f32) -> i32 {
    use std::arch::x86_64::*;
    _mm_cvttss_si32(_mm_set_ss(v))
}

#[inline(always)]
fn compute_descriptor_core(
    mag_img: &[f32; PM_N],
    ang_img: &[f32; PM_N],
    kp: &mut Keypoint,
    floor_cell: impl Fn(f32) -> i32,
    trunc_bin: impl Fn(f32) -> i32,
) {
    // Pad 4x4 spatial cells by 1 on each side (6x6) so out-of-bounds border
    // cells (-1 and 4) scatter harmlessly into indices 0 and 5 with zero branches.
    let mut hist = Zeroizing::new([[[0f32; PS_OBINS]; PS_D + 2]; PS_D + 2]);

    let cell = PS_MAGFAC * kp.scale;
    let ct = kp.ori.cos();
    let st = kp.ori.sin();
    let radius = (cell * (PS_D as f32 + 1.0) * 0.5 * std::f32::consts::SQRT_2 + 0.5) as i32;
    let xi = (kp.x + 0.5) as i32;
    let yi = (kp.y + 0.5) as i32;
    let dy_min = (-radius).max(-yi);
    let dy_max = radius.min(PM_H as i32 - 1 - yi);
    let dx_min = (-radius).max(-xi);
    let dx_max = radius.min(PM_W as i32 - 1 - xi);
    let inv_expden = 1.0f32 / (2.0 * (0.5 * PS_D as f32) * (0.5 * PS_D as f32)); // exact 0.125
    let half_span = (PS_D as f32 * 0.5 + 0.5) * cell; // 2.5 * cell
    let dx_min_f = dx_min as f32;
    let dx_max_f = dx_max as f32;
    let tau = 2.0 * PI;
    let kp_ori = kp.ori;

    for dy in dy_min..=dy_max {
        let row = (yi + dy) as usize * PM_W;
        let dyf = dy as f32;
        let st_dy = st * dyf;
        let ct_dy = ct * dyf;

        // Analytically narrow dx to the rotated [-2.5*cell, 2.5*cell]^2 square
        // without calling libm floorf/ceilf; exact cbx/cby bounds still run below.
        let mut r_dx_min = dx_min;
        let mut r_dx_max = dx_max;
        if ct.abs() > 1e-6 {
            let t0 = (-half_span - st_dy) / ct;
            let t1 = (half_span - st_dy) / ct;
            let lo = t0.min(t1);
            let hi = t0.max(t1);
            if lo > dx_max_f + 1.0 || hi < dx_min_f - 1.0 {
                continue;
            }
            r_dx_min = r_dx_min.max((lo.clamp(dx_min_f, dx_max_f) as i32) - 2);
            r_dx_max = r_dx_max.min((hi.clamp(dx_min_f, dx_max_f) as i32) + 2);
        } else if st_dy.abs() >= half_span + 1.0 {
            continue;
        }
        if st.abs() > 1e-6 {
            let t0 = (-half_span - ct_dy) / (-st);
            let t1 = (half_span - ct_dy) / (-st);
            let lo = t0.min(t1);
            let hi = t0.max(t1);
            if lo > dx_max_f + 1.0 || hi < dx_min_f - 1.0 {
                continue;
            }
            r_dx_min = r_dx_min.max((lo.clamp(dx_min_f, dx_max_f) as i32) - 2);
            r_dx_max = r_dx_max.min((hi.clamp(dx_min_f, dx_max_f) as i32) + 2);
        } else if ct_dy.abs() >= half_span + 1.0 {
            continue;
        }
        if r_dx_min > r_dx_max {
            continue;
        }

        let mag_row = &mag_img[row..row + PM_W];
        let ang_row = &ang_img[row..row + PM_W];
        for dx in r_dx_min..=r_dx_max {
            let dxf = dx as f32;
            let rx = (ct * dxf + st_dy) / cell;
            let ry = (-st * dxf + ct_dy) / cell;
            let cbx = rx + PS_D as f32 * 0.5 - 0.5;
            let cby = ry + PS_D as f32 * 0.5 - 0.5;
            if !(cbx > -1.0 && cbx < PS_D as f32 && cby > -1.0 && cby < PS_D as f32) {
                continue;
            }

            let col = ((xi + dx) as usize).min(PM_W - 1);
            let w = (-(rx * rx + ry * ry) * inv_expden).exp();
            let mut ang = ang_row[col] - kp_ori;
            // Branchless wrap for the guaranteed [-3.1*PI, 1.1*PI] range; exact
            // IEEE-754 parity with repeated +/- 2*PI loops.
            ang += if ang < 0.0 { tau } else { 0.0 };
            ang += if ang < 0.0 { tau } else { 0.0 };
            ang -= if ang >= tau { tau } else { 0.0 };
            if ang < 0.0 || ang >= tau {
                while ang < 0.0 {
                    ang += tau;
                }
                while ang >= tau {
                    ang -= tau;
                }
            }
            let obin = ang / tau * PS_OBINS as f32;
            let wmag = w * mag_row[col];

            // Exact floor without calling libm floorf: cbx,cby in (-1,4), obin in [0,8].
            let x0 = floor_cell(cbx);
            let y0 = floor_cell(cby);
            let o0 = trunc_bin(obin);
            let fx = cbx - x0 as f32;
            let fy = cby - y0 as f32;
            let fo = obin - o0 as f32;
            let o_a = (o0 & 7) as usize;
            let o_b = ((o0 + 1) & 7) as usize;
            let wo0 = 1.0 - fo;
            let fx0 = 1.0 - fx;
            let fy0 = 1.0 - fy;

            let ux0 = ((x0 + 1) as usize).min(PS_D);
            let uy0 = ((y0 + 1) as usize).min(PS_D);

            let wmy0 = wmag * fy0;
            let w00 = wmy0 * fx0;
            let w01 = wmy0 * fx;
            hist[uy0][ux0][o_a] += w00 * wo0;
            hist[uy0][ux0][o_b] += w00 * fo;
            hist[uy0][ux0 + 1][o_a] += w01 * wo0;
            hist[uy0][ux0 + 1][o_b] += w01 * fo;

            let wmy1 = wmag * fy;
            let w10 = wmy1 * fx0;
            let w11 = wmy1 * fx;
            hist[uy0 + 1][ux0][o_a] += w10 * wo0;
            hist[uy0 + 1][ux0][o_b] += w10 * fo;
            hist[uy0 + 1][ux0 + 1][o_a] += w11 * wo0;
            hist[uy0 + 1][ux0 + 1][o_b] += w11 * fo;
        }
    }

    // Flatten interior 4x4 cells (indices 1..=4).
    let mut idx = 0;
    for iy in 0..PS_D {
        for ix in 0..PS_D {
            for io in 0..PS_OBINS {
                kp.desc[idx] = hist[iy + 1][ix + 1][io];
                idx += 1;
            }
        }
    }

    // SIFT normalization: unit-norm → clamp 0.2 → renorm.
    let norm = kp.desc.iter().map(|&v| v * v).sum::<f32>().sqrt().max(1e-9);
    for v in &mut kp.desc {
        *v = (*v / norm).min(0.2);
    }
    let norm2 = kp.desc.iter().map(|&v| v * v).sum::<f32>().sqrt().max(1e-9);
    for v in &mut kp.desc {
        *v /= norm2;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn compute_descriptor_avx2(mag_img: &[f32; PM_N], ang_img: &[f32; PM_N], kp: &mut Keypoint) {
    compute_descriptor_core(
        mag_img,
        ang_img,
        kp,
        |v| floor_cell_avx2(v),
        |v| trunc_bin_avx2(v),
    );
}

fn compute_descriptor(mag_img: &[f32; PM_N], ang_img: &[f32; PM_N], kp: &mut Keypoint) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        unsafe {
            compute_descriptor_avx2(mag_img, ang_img, kp);
        }
        return;
    }
    compute_descriptor_core(mag_img, ang_img, kp, floor_cell_scalar, trunc_bin_scalar);
}

// ---- Capture quality -------------------------------------------------------

const Q_BS: usize = 8;
const Q_ENERGY: f32 = 6.0;
const Q_MIN_BLOCKS: usize = 10;

/// Orientation-tensor coherence quality score in [0, 1].
///
/// High when the frame carries clear ridge flow across enough sensor area;
/// low for weak/dry presses or tiny corner touches. Reject frames below ~0.52.
pub fn quality(f: &Frame) -> f32 {
    let nbx = PM_W / Q_BS;
    let nby = PM_H / Q_BS;
    let mut covered = 0usize;
    let mut cohsum = 0.0f64;

    for by in 0..nby {
        for bx in 0..nbx {
            let mut gxx = 0.0f64;
            let mut gyy = 0.0f64;
            let mut gxy = 0.0f64;
            let mut energy = 0.0f64;

            for yy in 1..Q_BS - 1 {
                for xx in 1..Q_BS - 1 {
                    let x = bx * Q_BS + xx;
                    let y = by * Q_BS + yy;
                    let gx = (f.px[y * PM_W + x + 1] - f.px[y * PM_W + x - 1]) as f64;
                    let gy = (f.px[(y + 1) * PM_W + x] - f.px[(y - 1) * PM_W + x]) as f64;
                    gxx += gx * gx;
                    gyy += gy * gy;
                    gxy += gx * gy;
                    energy += gx * gx + gy * gy;
                }
            }
            let tr = gxx + gyy;
            if energy <= Q_ENERGY as f64 || tr <= 1e-6 {
                continue;
            }
            let coher = ((gxx - gyy).powi(2) + 4.0 * gxy * gxy).sqrt() / tr;
            covered += 1;
            cohsum += coher;
        }
    }
    if covered == 0 {
        0.0
    } else {
        let coverage = (covered as f64 / Q_MIN_BLOCKS as f64).min(1.0);
        ((cohsum / covered as f64) * coverage) as f32
    }
}

// ---- Feature extraction ----------------------------------------------------

/// Extract keypoints and SIFT-128 descriptors from a destriped frame.
pub fn extract(f: &Frame) -> Features {
    const SCALES: [f32; 4] = [1.2, 1.6, 2.2, 3.0];
    const CAND_CAP: usize = MAX_KPTS * 8;
    let mut ws = ExtractScratch::new();
    let mut cand = Zeroizing::new(Vec::with_capacity(CAND_CAP));
    for sigma in SCALES {
        detect_scale(&f.px, sigma, &mut cand, CAND_CAP, &mut ws);
    }

    let mut kept = Zeroizing::new([Candidate { x: 0.0, y: 0.0, scale: 0.0, resp: 0.0 }; MAX_KPTS]);
    let nk = spatial_nms(&mut cand[..], &mut kept[..]);

    gaussian_blur_with_tmp(&f.px, &mut ws.sm, &mut ws.tmp, 1.0);
    gradients(&ws.sm, &mut ws.gx, &mut ws.gy);
    for i in 0..PM_N {
        let gxv = ws.gx[i];
        let gyv = ws.gy[i];
        ws.a[i] = (gxv * gxv + gyv * gyv).sqrt();
        let ang = gyv.atan2(gxv);
        ws.b[i] = ang;
        let mut pos_ang = ang;
        if pos_ang < 0.0 {
            pos_ang += 2.0 * PI;
        }
        ws.ori_bin[i] = ((pos_ang / (2.0 * PI) * ORI_BINS as f32) as usize).min(ORI_BINS - 1) as u8;
    }

    static ORI_LUTS: OnceLock<[OriLut; 4]> = OnceLock::new();
    let ori_luts = ORI_LUTS.get_or_init(|| {
        [
            OriLut::new(SCALES[0]),
            OriLut::new(SCALES[1]),
            OriLut::new(SCALES[2]),
            OriLut::new(SCALES[3]),
        ]
    });

    let mut out = Features::new();
    for i in 0..nk {
        let mut kp = Keypoint {
            x: kept[i].x,
            y: kept[i].y,
            scale: kept[i].scale,
            resp: kept[i].resp,
            ori: 0.0,
            desc: [0.0; DESC_DIM],
        };
        kp.ori = dominant_orientation(&ws.a, &ws.ori_bin, kp.x, kp.y, kp.scale, ori_luts);
        compute_descriptor(&ws.a, &ws.b, &mut kp);
        out.kp.push(kp);
    }
    out
}

// ---- Matching --------------------------------------------------------------

const PS_RATIO: f32 = 0.92;
const PS_DIST_TOL_A: f32 = 0.15;
const PS_DIST_TOL_B: f32 = 2.5;
const PS_ORI_TOL: f32 = 0.45;
const PS_MIN_SEP: f32 = 3.0;
const SE2_REPROJ_TOL: f32 = 2.5;
const MIN_INLIER_SPAN: f32 = 10.0;
const MIN_INLIER_WIDTH: f32 = 2.5;

#[inline(always)]
fn desc_dist2_scalar(a: &[f32; DESC_DIM], b: &[f32; DESC_DIM]) -> f32 {
    let mut acc = [0.0f32; 8];
    for (ca, cb) in a.chunks_exact(8).zip(b.chunks_exact(8)) {
        for lane in 0..8 {
            let d = ca[lane] - cb[lane];
            acc[lane] += d * d;
        }
    }
    (acc[0] + acc[1]) + (acc[2] + acc[3]) + (acc[4] + acc[5]) + (acc[6] + acc[7])
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
#[inline]
unsafe fn hsum256_avx2(v: std::arch::x86_64::__m256) -> f32 {
    use std::arch::x86_64::*;
    let hi = _mm256_extractf128_ps(v, 1);
    let lo = _mm256_castps256_ps128(v);
    let sum128 = _mm_add_ps(lo, hi);
    let shuf = _mm_movehdup_ps(sum128);
    let sums = _mm_add_ps(sum128, shuf);
    let shuf2 = _mm_movehl_ps(shuf, sums);
    _mm_cvtss_f32(_mm_add_ss(sums, shuf2))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
#[inline]
unsafe fn hsum4_avx2(
    v0: std::arch::x86_64::__m256,
    v1: std::arch::x86_64::__m256,
    v2: std::arch::x86_64::__m256,
    v3: std::arch::x86_64::__m256,
) -> [f32; 4] {
    use std::arch::x86_64::*;
    let t0 = _mm256_hadd_ps(v0, v1);
    let t1 = _mm256_hadd_ps(v2, v3);
    let t2 = _mm256_hadd_ps(t0, t1);
    let lo = _mm256_castps256_ps128(t2);
    let hi = _mm256_extractf128_ps(t2, 1);
    let mut out = [0.0f32; 4];
    _mm_storeu_ps(out.as_mut_ptr(), _mm_add_ps(lo, hi));
    out
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
#[inline(never)]
unsafe fn dot_4x3_avx2(
    p0: *const f32,
    p1: *const f32,
    p2: *const f32,
    p3: *const f32,
    rp0: *const f32,
    rp1: *const f32,
    rp2: *const f32,
) -> [[f32; 4]; 3] {
    use std::arch::x86_64::*;
    let mut a00 = _mm256_setzero_ps();
    let mut a01 = _mm256_setzero_ps();
    let mut a02 = _mm256_setzero_ps();
    let mut a10 = _mm256_setzero_ps();
    let mut a11 = _mm256_setzero_ps();
    let mut a12 = _mm256_setzero_ps();
    let mut a20 = _mm256_setzero_ps();
    let mut a21 = _mm256_setzero_ps();
    let mut a22 = _mm256_setzero_ps();
    let mut a30 = _mm256_setzero_ps();
    let mut a31 = _mm256_setzero_ps();
    let mut a32 = _mm256_setzero_ps();
    let mut k = 0usize;
    while k < DESC_DIM {
        let r0 = _mm256_loadu_ps(rp0.add(k));
        let r1 = _mm256_loadu_ps(rp1.add(k));
        let r2 = _mm256_loadu_ps(rp2.add(k));
        let pv0 = _mm256_loadu_ps(p0.add(k));
        a00 = _mm256_fmadd_ps(pv0, r0, a00);
        a01 = _mm256_fmadd_ps(pv0, r1, a01);
        a02 = _mm256_fmadd_ps(pv0, r2, a02);
        let pv1 = _mm256_loadu_ps(p1.add(k));
        a10 = _mm256_fmadd_ps(pv1, r0, a10);
        a11 = _mm256_fmadd_ps(pv1, r1, a11);
        a12 = _mm256_fmadd_ps(pv1, r2, a12);
        let pv2 = _mm256_loadu_ps(p2.add(k));
        a20 = _mm256_fmadd_ps(pv2, r0, a20);
        a21 = _mm256_fmadd_ps(pv2, r1, a21);
        a22 = _mm256_fmadd_ps(pv2, r2, a22);
        let pv3 = _mm256_loadu_ps(p3.add(k));
        a30 = _mm256_fmadd_ps(pv3, r0, a30);
        a31 = _mm256_fmadd_ps(pv3, r1, a31);
        a32 = _mm256_fmadd_ps(pv3, r2, a32);
        k += 8;
    }
    [
        hsum4_avx2(a00, a10, a20, a30),
        hsum4_avx2(a01, a11, a21, a31),
        hsum4_avx2(a02, a12, a22, a32),
    ]
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn compute_nn_avx2(
    probe: &[Keypoint],
    reference: &[Keypoint],
    ref_nn: &mut [usize],
    ref_best: &mut [f32],
    ref_second: &mut [f32],
    probe_nn: &mut Vec<ProbeNn>,
) {
    use std::arch::x86_64::*;

    #[inline(always)]
    unsafe fn norm2_avx2(desc: &[f32; DESC_DIM]) -> f32 {
        let ptr = desc.as_ptr();
        let mut a0 = _mm256_setzero_ps();
        let mut a1 = _mm256_setzero_ps();
        let mut k = 0usize;
        while k < DESC_DIM {
            let v0 = _mm256_loadu_ps(ptr.add(k));
            let v1 = _mm256_loadu_ps(ptr.add(k + 8));
            a0 = _mm256_fmadd_ps(v0, v0, a0);
            a1 = _mm256_fmadd_ps(v1, v1, a1);
            k += 16;
        }
        hsum256_avx2(_mm256_add_ps(a0, a1))
    }

    let pn = probe.len();
    let rn = reference.len();
    if rn > i32::MAX as usize {
        compute_nn_scalar(probe, reference, ref_nn, ref_best, ref_second, probe_nn);
        return;
    }

    let mut p_norm_stack = Zeroizing::new([0.0f32; MAX_KPTS]);
    let mut r_norm_stack = Zeroizing::new([0.0f32; MAX_KPTS]);
    let mut p_norm_heap = Zeroizing::new(Vec::new());
    let mut r_norm_heap = Zeroizing::new(Vec::new());
    let p_norm2: &mut [f32] = if pn <= MAX_KPTS {
        &mut p_norm_stack[..pn]
    } else {
        p_norm_heap.resize(pn, 0.0);
        &mut p_norm_heap[..]
    };
    let r_norm2: &mut [f32] = if rn <= MAX_KPTS {
        &mut r_norm_stack[..rn]
    } else {
        r_norm_heap.resize(rn, 0.0);
        &mut r_norm_heap[..]
    };

    for (dst, kp) in p_norm2.iter_mut().zip(probe.iter()) {
        let n2 = norm2_avx2(&kp.desc);
        if !n2.is_finite() || n2 > 1e6 {
            compute_nn_scalar(probe, reference, ref_nn, ref_best, ref_second, probe_nn);
            return;
        }
        *dst = n2;
    }
    for (dst, kp) in r_norm2.iter_mut().zip(reference.iter()) {
        let n2 = norm2_avx2(&kp.desc);
        if !n2.is_finite() || n2 > 1e6 {
            compute_nn_scalar(probe, reference, ref_nn, ref_best, ref_second, probe_nn);
            return;
        }
        *dst = n2;
    }

    let zero_v = _mm_setzero_ps();
    let two_v = _mm_set1_ps(2.0);
    let mut p_best_stack = Zeroizing::new([f32::MAX; MAX_KPTS]);
    let mut p_sec_stack = Zeroizing::new([f32::MAX; MAX_KPTS]);
    let mut p_bj_stack = Zeroizing::new([0i32; MAX_KPTS]);
    let mut p_best_heap = Zeroizing::new(Vec::new());
    let mut p_sec_heap = Zeroizing::new(Vec::new());
    let mut p_bj_heap = Zeroizing::new(Vec::new());
    let (p_best, p_sec, p_bj): (&mut [f32], &mut [f32], &mut [i32]) = if pn <= MAX_KPTS {
        (&mut p_best_stack[..pn], &mut p_sec_stack[..pn], &mut p_bj_stack[..pn])
    } else {
        p_best_heap.resize(pn, f32::MAX);
        p_sec_heap.resize(pn, f32::MAX);
        p_bj_heap.resize(pn, 0);
        (&mut p_best_heap[..], &mut p_sec_heap[..], &mut p_bj_heap[..])
    };

    // L1D-resident reference tile (36 keypoints ~= 19 KiB) cuts L2->L1 traffic ~6-8x.
    const REF_TILE: usize = 36;
    let mut j0 = 0usize;
    while j0 < rn {
        let j_end = (j0 + REF_TILE).min(rn);
        let mut i = 0usize;
        while i + 4 <= pn {
            let p0 = probe[i].desc.as_ptr();
            let p1 = probe[i + 1].desc.as_ptr();
            let p2 = probe[i + 2].desc.as_ptr();
            let p3 = probe[i + 3].desc.as_ptr();
            let pn4_v = _mm_loadu_ps(p_norm2.as_ptr().add(i));
            let mut best_v = _mm_loadu_ps(p_best.as_ptr().add(i));
            let mut second_v = _mm_loadu_ps(p_sec.as_ptr().add(i));
            let mut bj_v = _mm_loadu_si128(p_bj.as_ptr().add(i) as *const __m128i);

            let mut j = j0;
            while j + 3 <= j_end {
                let dots_cols = dot_4x3_avx2(
                    p0,
                    p1,
                    p2,
                    p3,
                    reference[j].desc.as_ptr(),
                    reference[j + 1].desc.as_ptr(),
                    reference[j + 2].desc.as_ptr(),
                );
                for (c, dots) in dots_cols.iter().enumerate() {
                    let jj = j + c;
                    let dots4 = _mm_loadu_ps(dots.as_ptr());
                    let rn_v = _mm_set1_ps(r_norm2[jj]);
                    let d4 =
                        _mm_max_ps(zero_v, _mm_fnmadd_ps(two_v, dots4, _mm_add_ps(pn4_v, rn_v)));

                    let lt_best = _mm_cmplt_ps(d4, best_v);
                    let min_sec = _mm_min_ps(second_v, d4);
                    second_v = _mm_blendv_ps(min_sec, best_v, lt_best);
                    best_v = _mm_blendv_ps(best_v, d4, lt_best);
                    bj_v = _mm_blendv_epi8(
                        bj_v,
                        _mm_set1_epi32(jj as i32),
                        _mm_castps_si128(lt_best),
                    );

                    let rs = ref_second[jj];
                    let ref_mask = _mm_movemask_ps(_mm_cmplt_ps(d4, _mm_set1_ps(rs)));
                    if ref_mask != 0 {
                        let mut dists = [0.0f32; 4];
                        _mm_storeu_ps(dists.as_mut_ptr(), d4);
                        let mut rb = ref_best[jj];
                        let mut rs_cur = rs;
                        let mut rnn = ref_nn[jj];
                        let mut m = ref_mask as u32;
                        while m != 0 {
                            let t = m.trailing_zeros() as usize;
                            m &= m - 1;
                            let d = dists[t];
                            if d < rb {
                                rs_cur = rb;
                                rb = d;
                                rnn = i + t;
                            } else if d < rs_cur {
                                rs_cur = d;
                            }
                        }
                        ref_best[jj] = rb;
                        ref_second[jj] = rs_cur;
                        ref_nn[jj] = rnn;
                    }
                }
                j += 3;
            }
            while j < j_end {
                let r = reference[j].desc.as_ptr();
                let mut a0 = _mm256_setzero_ps();
                let mut a1 = _mm256_setzero_ps();
                let mut a2 = _mm256_setzero_ps();
                let mut a3 = _mm256_setzero_ps();
                let mut k = 0usize;
                while k < DESC_DIM {
                    let rv = _mm256_loadu_ps(r.add(k));
                    a0 = _mm256_fmadd_ps(_mm256_loadu_ps(p0.add(k)), rv, a0);
                    a1 = _mm256_fmadd_ps(_mm256_loadu_ps(p1.add(k)), rv, a1);
                    a2 = _mm256_fmadd_ps(_mm256_loadu_ps(p2.add(k)), rv, a2);
                    a3 = _mm256_fmadd_ps(_mm256_loadu_ps(p3.add(k)), rv, a3);
                    k += 8;
                }
                let dots = hsum4_avx2(a0, a1, a2, a3);
                let dots4 = _mm_loadu_ps(dots.as_ptr());
                let rn_v = _mm_set1_ps(r_norm2[j]);
                let d4 = _mm_max_ps(zero_v, _mm_fnmadd_ps(two_v, dots4, _mm_add_ps(pn4_v, rn_v)));

                let lt_best = _mm_cmplt_ps(d4, best_v);
                let min_sec = _mm_min_ps(second_v, d4);
                second_v = _mm_blendv_ps(min_sec, best_v, lt_best);
                best_v = _mm_blendv_ps(best_v, d4, lt_best);
                bj_v = _mm_blendv_epi8(
                    bj_v,
                    _mm_set1_epi32(j as i32),
                    _mm_castps_si128(lt_best),
                );

                let rs = ref_second[j];
                let ref_mask = _mm_movemask_ps(_mm_cmplt_ps(d4, _mm_set1_ps(rs)));
                if ref_mask != 0 {
                    let mut dists = [0.0f32; 4];
                    _mm_storeu_ps(dists.as_mut_ptr(), d4);
                    let mut rb = ref_best[j];
                    let mut rs_cur = rs;
                    let mut rnn = ref_nn[j];
                    let mut m = ref_mask as u32;
                    while m != 0 {
                        let t = m.trailing_zeros() as usize;
                        m &= m - 1;
                        let d = dists[t];
                        if d < rb {
                            rs_cur = rb;
                            rb = d;
                            rnn = i + t;
                        } else if d < rs_cur {
                            rs_cur = d;
                        }
                    }
                    ref_best[j] = rb;
                    ref_second[j] = rs_cur;
                    ref_nn[j] = rnn;
                }
                j += 1;
            }
            _mm_storeu_ps(p_best.as_mut_ptr().add(i), best_v);
            _mm_storeu_ps(p_sec.as_mut_ptr().add(i), second_v);
            _mm_storeu_si128(p_bj.as_mut_ptr().add(i) as *mut __m128i, bj_v);
            i += 4;
        }
        while i < pn {
            let p0 = probe[i].desc.as_ptr();
            let pn_i = p_norm2[i];
            let mut best = p_best[i];
            let mut second = p_sec[i];
            let mut bj = p_bj[i] as usize;
            for j in j0..j_end {
                let r = reference[j].desc.as_ptr();
                let mut a0 = _mm256_setzero_ps();
                let mut a1 = _mm256_setzero_ps();
                let mut k = 0usize;
                while k < DESC_DIM {
                    a0 = _mm256_fmadd_ps(
                        _mm256_loadu_ps(p0.add(k)),
                        _mm256_loadu_ps(r.add(k)),
                        a0,
                    );
                    a1 = _mm256_fmadd_ps(
                        _mm256_loadu_ps(p0.add(k + 8)),
                        _mm256_loadu_ps(r.add(k + 8)),
                        a1,
                    );
                    k += 16;
                }
                let d = (pn_i + r_norm2[j] - 2.0 * hsum256_avx2(_mm256_add_ps(a0, a1))).max(0.0);
                if d < ref_second[j] {
                    if d < ref_best[j] {
                        ref_second[j] = ref_best[j];
                        ref_best[j] = d;
                        ref_nn[j] = i;
                    } else {
                        ref_second[j] = d;
                    }
                }
                if d < second {
                    if d < best {
                        second = best;
                        best = d;
                        bj = j;
                    } else {
                        second = d;
                    }
                }
            }
            p_best[i] = best;
            p_sec[i] = second;
            p_bj[i] = bj as i32;
            i += 1;
        }
        j0 = j_end;
    }
    for i in 0..pn {
        probe_nn.push(ProbeNn { bj: p_bj[i] as usize, best: p_best[i], second: p_sec[i] });
    }
}

fn compute_nn_scalar(
    probe: &[Keypoint],
    reference: &[Keypoint],
    ref_nn: &mut [usize],
    ref_best: &mut [f32],
    ref_second: &mut [f32],
    probe_nn: &mut Vec<ProbeNn>,
) {
    let pn = probe.len();
    let rn = reference.len();
    for i in 0..pn {
        let mut best = f32::MAX;
        let mut second = f32::MAX;
        let mut bj = 0usize;
        let pdesc = &probe[i].desc;
        for j in 0..rn {
            let d = desc_dist2_scalar(pdesc, &reference[j].desc);
            if d < ref_best[j] {
                ref_second[j] = ref_best[j];
                ref_best[j] = d;
                ref_nn[j] = i;
            } else if d < ref_second[j] {
                ref_second[j] = d;
            }
            if d < best {
                second = best;
                best = d;
                bj = j;
            } else if d < second {
                second = d;
            }
        }
        probe_nn.push(ProbeNn { bj, best, second });
    }
}

fn ang_wrap(a: f32) -> f32 {
    (a + PI).rem_euclid(std::f32::consts::TAU) - PI
}

#[derive(Clone, Copy)]
struct Corr {
    px: f32,
    py: f32,
    rx: f32,
    ry: f32,
    dori: f32,
}

impl Zeroize for Corr {
    fn zeroize(&mut self) {
        self.px.zeroize();
        self.py.zeroize();
        self.rx.zeroize();
        self.ry.zeroize();
        self.dori.zeroize();
    }
}

#[derive(Clone, Copy)]
struct ProbeNn {
    bj: usize,
    best: f32,
    second: f32,
}

impl Zeroize for ProbeNn {
    fn zeroize(&mut self) {
        self.bj.zeroize();
        self.best.zeroize();
        self.second.zeroize();
    }
}

fn kabsch_se2(corr: &[Corr], indices: &[usize]) -> Option<(f32, f32, f32)> {
    let n = indices.len() as f32;
    if indices.len() < 2 {
        return None;
    }
    let (mut pmx, mut pmy, mut rmx, mut rmy) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    for &idx in indices {
        pmx += corr[idx].px;
        pmy += corr[idx].py;
        rmx += corr[idx].rx;
        rmy += corr[idx].ry;
    }
    pmx /= n;
    pmy /= n;
    rmx /= n;
    rmy /= n;

    let (mut c, mut s) = (0.0f32, 0.0f32);
    for &idx in indices {
        let px = corr[idx].px - pmx;
        let py = corr[idx].py - pmy;
        let rx = corr[idx].rx - rmx;
        let ry = corr[idx].ry - rmy;
        c += px * rx + py * ry;
        s += px * ry - py * rx;
    }
    if c * c + s * s < 1e-6 {
        return None;
    }
    let theta = s.atan2(c);
    let ct = theta.cos();
    let st = theta.sin();
    let tx = rmx - (ct * pmx - st * pmy);
    let ty = rmy - (st * pmx + ct * pmy);
    Some((theta, tx, ty))
}

fn se2_inliers(corr: &[Corr], clique: &[usize]) -> i32 {
    if clique.len() < 3 {
        return clique.len() as i32;
    }
    let Some((theta0, tx0, ty0)) = kabsch_se2(corr, clique) else {
        return 0;
    };
    let ct0 = theta0.cos();
    let st0 = theta0.sin();
    let loose2 = (SE2_REPROJ_TOL * 1.5) * (SE2_REPROJ_TOL * 1.5);
    let mut refined = Zeroizing::new(Vec::with_capacity(clique.len()));
    for &idx in clique {
        let p = &corr[idx];
        let ex = (ct0 * p.px - st0 * p.py + tx0) - p.rx;
        let ey = (st0 * p.px + ct0 * p.py + ty0) - p.ry;
        if ex * ex + ey * ey <= loose2 && ang_wrap(p.dori - theta0).abs() <= PS_ORI_TOL {
            refined.push(idx);
        }
    }
    let (theta, tx, ty) = if refined.len() >= 3 {
        kabsch_se2(corr, &refined).unwrap_or((theta0, tx0, ty0))
    } else {
        (theta0, tx0, ty0)
    };
    let ct = theta.cos();
    let st = theta.sin();
    let tol2 = SE2_REPROJ_TOL * SE2_REPROJ_TOL;
    let mut accepted = Zeroizing::new(Vec::with_capacity(clique.len()));
    for &idx in clique {
        let p = &corr[idx];
        let ex = (ct * p.px - st * p.py + tx) - p.rx;
        let ey = (st * p.px + ct * p.py + ty) - p.ry;
        if ex * ex + ey * ey <= tol2 && ang_wrap(p.dori - theta).abs() <= PS_ORI_TOL {
            accepted.push(idx);
        }
    }
    if accepted.len() >= 5 {
        let min_span2 = MIN_INLIER_SPAN * MIN_INLIER_SPAN;
        let min_width2 = MIN_INLIER_WIDTH * MIN_INLIER_WIDTH;
        let mut max_p2 = 0.0f32;
        let mut max_r2 = 0.0f32;
        let mut p_pair = (0usize, 0usize);
        let mut r_pair = (0usize, 0usize);
        for a in 0..accepted.len() {
            let ca = &corr[accepted[a]];
            for b in a + 1..accepted.len() {
                let cb = &corr[accepted[b]];
                let pdx = ca.px - cb.px;
                let pdy = ca.py - cb.py;
                let dp2 = pdx * pdx + pdy * pdy;
                if dp2 > max_p2 {
                    max_p2 = dp2;
                    p_pair = (a, b);
                }
                let rdx = ca.rx - cb.rx;
                let rdy = ca.ry - cb.ry;
                let dr2 = rdx * rdx + rdy * rdy;
                if dr2 > max_r2 {
                    max_r2 = dr2;
                    r_pair = (a, b);
                }
            }
        }
        if max_p2 < min_span2 || max_r2 < min_span2 {
            return 0;
        }
        // Reject degenerate 1D collinear alignments along a single ridge line.
        let pa = &corr[accepted[p_pair.0]];
        let pb = &corr[accepted[p_pair.1]];
        let pvx = pb.px - pa.px;
        let pvy = pb.py - pa.py;
        let mut max_pcross2 = 0.0f32;
        for &idx in accepted.iter() {
            let c = &corr[idx];
            let cross = pvx * (c.py - pa.py) - pvy * (c.px - pa.px);
            max_pcross2 = max_pcross2.max(cross * cross);
        }
        let ra = &corr[accepted[r_pair.0]];
        let rb = &corr[accepted[r_pair.1]];
        let rvx = rb.rx - ra.rx;
        let rvy = rb.ry - ra.ry;
        let mut max_rcross2 = 0.0f32;
        for &idx in accepted.iter() {
            let c = &corr[idx];
            let cross = rvx * (c.ry - ra.ry) - rvy * (c.rx - ra.rx);
            max_rcross2 = max_rcross2.max(cross * cross);
        }
        if max_pcross2 < min_width2 * max_p2 || max_rcross2 < min_width2 * max_r2 {
            return 0;
        }
    }
    accepted.len() as i32
}

/// Geometric inlier count of `probe` vs `reference`.
pub fn match_features(probe: &Features, reference: &Features) -> i32 {
    if probe.kp.is_empty() || reference.kp.is_empty() {
        return 0;
    }
    let pn = probe.kp.len();
    let rn = reference.kp.len();

    let mut ref_nn_stack = Zeroizing::new([0usize; MAX_KPTS]);
    let mut ref_best_stack = Zeroizing::new([f32::MAX; MAX_KPTS]);
    let mut ref_second_stack = Zeroizing::new([f32::MAX; MAX_KPTS]);
    let mut ref_nn_heap = Zeroizing::new(Vec::new());
    let mut ref_best_heap = Zeroizing::new(Vec::new());
    let mut ref_second_heap = Zeroizing::new(Vec::new());
    let (ref_nn, ref_best, ref_second): (&mut [usize], &mut [f32], &mut [f32]) = if rn <= MAX_KPTS {
        (&mut ref_nn_stack[..rn], &mut ref_best_stack[..rn], &mut ref_second_stack[..rn])
    } else {
        ref_nn_heap.resize(rn, 0usize);
        ref_best_heap.resize(rn, f32::MAX);
        ref_second_heap.resize(rn, f32::MAX);
        (&mut ref_nn_heap[..], &mut ref_best_heap[..], &mut ref_second_heap[..])
    };
    let mut probe_nn = Zeroizing::new(Vec::with_capacity(pn));
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma") {
            unsafe {
                compute_nn_avx2(
                    &probe.kp,
                    &reference.kp,
                    ref_nn,
                    ref_best,
                    ref_second,
                    &mut probe_nn,
                );
            }
        } else {
            compute_nn_scalar(
                &probe.kp,
                &reference.kp,
                ref_nn,
                ref_best,
                ref_second,
                &mut probe_nn,
            );
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        compute_nn_scalar(
            &probe.kp,
            &reference.kp,
            ref_nn,
            ref_best,
            ref_second,
            &mut probe_nn,
        );
    }

    let ratio2 = PS_RATIO * PS_RATIO;
    let mut corr: Zeroizing<Vec<Corr>> = Zeroizing::new(Vec::new());
    for (i, &ProbeNn { bj, best, second }) in probe_nn.iter().enumerate() {
        if ref_nn[bj] != i {
            continue;
        }
        if best < ratio2 * second && ref_best[bj] < ratio2 * ref_second[bj] {
            corr.push(Corr {
                px: probe.kp[i].x,
                py: probe.kp[i].y,
                rx: reference.kp[bj].x,
                ry: reference.kp[bj].y,
                dori: reference.kp[bj].ori - probe.kp[i].ori,
            });
        }
    }
    let m = corr.len();
    if m == 0 {
        return 0;
    }

    // Pairwise compatibility: distance preservation + consistent SE(2) rotation.
    let min_sep2 = PS_MIN_SEP * PS_MIN_SEP;
    let mut comp = Zeroizing::new(vec![0u8; m * m]);
    let mut deg = Zeroizing::new(vec![0i32; m]);
    for i in 0..m {
        for j in i + 1..m {
            let pdx = corr[i].px - corr[j].px;
            let pdy = corr[i].py - corr[j].py;
            let dp2 = pdx * pdx + pdy * pdy;
            if dp2 < min_sep2 {
                continue;
            }
            let rdx = corr[i].rx - corr[j].rx;
            let rdy = corr[i].ry - corr[j].ry;
            let dr2 = rdx * rdx + rdy * rdy;
            if dr2 < min_sep2 {
                continue;
            }
            let dp = dp2.sqrt();
            let dr = dr2.sqrt();
            let dmax = dp.max(dr);
            let tol = PS_DIST_TOL_A * dmax + PS_DIST_TOL_B;
            if (dp - dr).abs() <= tol
                && ang_wrap(corr[i].dori - corr[j].dori).abs() <= PS_ORI_TOL
            {
                let vec_rot = (pdx * rdy - pdy * rdx).atan2(pdx * rdx + pdy * rdy);
                let vec_tol = PS_ORI_TOL + (PS_DIST_TOL_B / dmax).atan();
                if ang_wrap(vec_rot - corr[i].dori).abs() <= vec_tol
                    && ang_wrap(vec_rot - corr[j].dori).abs() <= vec_tol
                {
                    comp[i * m + j] = 1;
                    comp[j * m + i] = 1;
                    deg[i] += 1;
                    deg[j] += 1;
                }
            }
        }
    }

    // Greedy max-clique from each seed node in descending degree order + global SE(2) Kabsch fit.
    // Visiting high-degree candidates first avoids trapping a genuine clique behind an early
    // low-degree spurious correspondence; a single monotone pass is already maximal.
    let mut order: Zeroizing<Vec<usize>> = Zeroizing::new((0..m).collect());
    order.sort_unstable_by(|&a, &b| deg[b].cmp(&deg[a]).then_with(|| a.cmp(&b)));
    let mut clique: Zeroizing<Vec<usize>> = Zeroizing::new(Vec::with_capacity(m));
    let mut best_inliers = 0i32;
    for &s in order.iter() {
        if deg[s] < best_inliers {
            break;
        }
        clique.clear();
        clique.push(s);
        for &k in order.iter() {
            if deg[k] < best_inliers {
                break;
            }
            if k == s {
                continue;
            }
            if clique.iter().all(|&t| comp[k * m + t] != 0) {
                clique.push(k);
            }
        }
        if clique.len() as i32 <= best_inliers {
            continue;
        }
        let inliers = se2_inliers(&corr, &clique);
        if inliers > best_inliers {
            best_inliers = inliers;
        }
    }
    best_inliers
}

/// Gallery verify: max inlier count of `probe` over all reference feature sets.
pub fn verify(probe: &Features, gallery: &[Features]) -> i32 {
    gallery.iter().map(|g| match_features(probe, g)).max().unwrap_or(0)
}

#[cfg(test)]
mod matching_tests {
    use super::*;

    fn grid(offset_x: f32, offset_y: f32, descriptor_offset: usize) -> Features {
        Features {
            kp: (0..16)
                .map(|i| {
                    let mut desc = [0.0; DESC_DIM];
                    desc[i + descriptor_offset] = 1.0;
                    Keypoint {
                        x: 8.0 + (i % 4) as f32 * 10.0 + offset_x,
                        y: 8.0 + (i / 4) as f32 * 10.0 + offset_y,
                        scale: 1.0,
                        ori: 0.0,
                        resp: 1.0,
                        desc,
                    }
                })
                .collect(),
        }
    }

    #[test]
    fn matching_preserves_translation_and_reference_order() {
        let probe = grid(0.0, 0.0, 0);
        let mut reference = grid(4.0, 6.0, 0);
        assert_eq!(match_features(&probe, &reference), 16);
        reference.kp.reverse();
        assert_eq!(match_features(&probe, &reference), 16);
        reference.kp.truncate(12);
        assert_eq!(match_features(&probe, &reference), 12);
    }

    #[test]
    fn ambiguous_or_unrelated_descriptors_do_not_match() {
        let probe = grid(0.0, 0.0, 0);
        assert_eq!(match_features(&probe, &grid(0.0, 0.0, 64)), 0);
        let mut ambiguous = grid(0.0, 0.0, 0);
        for point in &mut ambiguous.kp {
            point.desc = [0.0; DESC_DIM];
            point.desc[0] = 1.0;
        }
        assert_eq!(match_features(&ambiguous, &ambiguous), 0);
        for point in &mut ambiguous.kp {
            point.desc = [f32::MAX; DESC_DIM];
        }
        assert_eq!(match_features(&probe, &ambiguous), 0);
        assert_eq!(match_features(&probe, &Features { kp: Vec::new() }), 0);
    }

    #[test]
    fn descriptor_similarity_requires_geometric_consistency() {
        let probe = grid(0.0, 0.0, 0);
        let mut reference = grid(0.0, 0.0, 0);
        for point in &mut reference.kp {
            point.x = 12.0;
            point.y = 12.0;
        }
        assert_eq!(match_features(&probe, &reference), 1);
    }

    #[test]
    fn rejects_reflected_and_rotation_inconsistent_layouts() {
        let probe = grid(0.0, 0.0, 0);

        // True 90-degree rigid rotation (positions + orientations) must still match fully.
        let rotated = Features {
            kp: probe
                .kp
                .iter()
                .map(|p| {
                    let cx = p.x - 23.0;
                    let cy = p.y - 23.0;
                    Keypoint {
                        x: 23.0 - cy,
                        y: 23.0 + cx,
                        ori: (p.ori + PI * 0.5).rem_euclid(std::f32::consts::TAU),
                        ..*p
                    }
                })
                .collect(),
        };
        assert_eq!(match_features(&probe, &rotated), 16);

        // Positions rotated 90 degrees while orientations stayed at 0 must be rejected.
        let inconsistent = Features {
            kp: rotated
                .kp
                .iter()
                .map(|p| Keypoint { ori: 0.0, ..*p })
                .collect(),
        };
        assert!(match_features(&probe, &inconsistent) < 5);

        // Mirror reflection preserves all pairwise distances but violates SE(2) geometry.
        let reflected = Features {
            kp: probe
                .kp
                .iter()
                .map(|p| Keypoint { x: 46.0 - p.x, ..*p })
                .collect(),
        };
        assert!(match_features(&probe, &reflected) < 5);
    }

    #[test]
    fn rejects_non_rigid_warped_cliques_and_asymmetric_ambiguity() {
        let probe = grid(0.0, 0.0, 0);

        // Genuine rigid transform + realistic 5% skin stretch + 1px jitter must still match strongly.
        let elastic_genuine = Features {
            kp: probe
                .kp
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let cx = (p.x - 23.0) * 1.04;
                    let cy = (p.y - 23.0) * 0.97;
                    let th = 0.35f32;
                    let jx = if i % 2 == 0 { 0.6 } else { -0.6 };
                    let jy = if i % 3 == 0 { -0.5 } else { 0.5 };
                    Keypoint {
                        x: 25.0 + cx * th.cos() - cy * th.sin() + jx,
                        y: 26.0 + cx * th.sin() + cy * th.cos() + jy,
                        ori: (p.ori + th).rem_euclid(std::f32::consts::TAU),
                        ..*p
                    }
                })
                .collect(),
        };
        assert_eq!(match_features(&probe, &elastic_genuine), 16);

        // Strong anisotropic scale/shear fails a global SE(2) rigid fit.
        let warped = Features {
            kp: probe
                .kp
                .iter()
                .map(|p| Keypoint {
                    x: p.x * 1.35 + p.y * 0.30,
                    y: p.y * 0.72,
                    ..*p
                })
                .collect(),
        };
        assert!(match_features(&probe, &warped) < 5);

        // Asymmetric ambiguity: identical probe descriptors matched against distinct reference.
        let mut same_probe = grid(0.0, 0.0, 0);
        for p in &mut same_probe.kp {
            p.desc = [0.0; DESC_DIM];
            p.desc[0] = 1.0;
        }
        assert_eq!(match_features(&same_probe, &probe), 0);
    }

    #[test]
    fn rejects_micro_patch_clustered_inliers() {
        // Five keypoints packed inside a 7x7 px micro-patch (max diameter < 10 px)
        // must not produce a valid match even when descriptors and SE(2) match.
        let coords = [(10.0, 10.0), (14.0, 10.0), (10.0, 14.0), (14.0, 14.0), (12.0, 17.5)];
        let micro = Features {
            kp: coords
                .iter()
                .enumerate()
                .map(|(i, &(x, y))| {
                    let mut desc = [0.0; DESC_DIM];
                    desc[i] = 1.0;
                    Keypoint { x, y, scale: 1.5, ori: 0.0, resp: 1.0, desc }
                })
                .collect(),
        };
        assert_eq!(match_features(&micro, &micro), 0);
    }

    #[test]
    fn rejects_collinear_1d_inliers() {
        let make = |coords: &[(f32, f32)]| Features {
            kp: coords
                .iter()
                .enumerate()
                .map(|(i, &(x, y))| {
                    let mut desc = [0.0; DESC_DIM];
                    desc[i] = 1.0;
                    Keypoint { x, y, scale: 1.5, ori: 0.0, resp: 1.0, desc }
                })
                .collect(),
        };

        // 5 points on a 24 px straight horizontal line (span=24, width=0) -> rejected.
        let line = make(&[(10.0, 20.0), (16.0, 20.0), (22.0, 20.0), (28.0, 20.0), (34.0, 20.0)]);
        assert_eq!(match_features(&line, &line), 0);

        // Near-collinear diagonal ribbon (width ~1 px < 2.5 px) -> rejected.
        let ribbon = make(&[(10.0, 10.0), (16.0, 16.8), (22.0, 21.5), (28.0, 28.5), (34.0, 34.0)]);
        assert_eq!(match_features(&ribbon, &ribbon), 0);

        // Genuine 2D constellation (span >= 10 px, width >= 2.5 px) -> accepted.
        let patch2d = make(&[(10.0, 10.0), (26.0, 10.0), (18.0, 18.0), (10.0, 26.0), (26.0, 26.0)]);
        assert_eq!(match_features(&patch2d, &patch2d), 5);
    }

    #[test]
    fn degree_ordered_clique_recovers_genuine_cluster_past_early_outliers() {
        // Place two early low-degree outlier correspondences at indices 0..2 that are
        // each coincidentally compatible with some genuine nodes, followed by a genuine
        // 6-keypoint 2D cluster at indices 2..8. Descending degree order must recover all 6.
        let genuine = [
            (10.0, 10.0),
            (26.0, 10.0),
            (42.0, 12.0),
            (12.0, 26.0),
            (28.0, 28.0),
            (44.0, 30.0),
        ];
        let mut p_kp = Vec::new();
        let mut r_kp = Vec::new();
        // Two outliers placed first (low indices): matching descriptors, shifted inconsistently.
        for (i, &(px, py, rx, ry)) in [
            (10.0, 18.0, 10.0, 18.0),
            (26.0, 18.0, 26.0, 18.0),
        ]
        .iter()
        .enumerate()
        {
            let mut desc = [0.0; DESC_DIM];
            desc[i] = 1.0;
            p_kp.push(Keypoint { x: px, y: py, scale: 1.5, ori: 0.0, resp: 1.0, desc });
            // Shift reference by a conflicting translation so outliers don't fit the genuine shift.
            r_kp.push(Keypoint { x: rx + 15.0, y: ry - 12.0, scale: 1.5, ori: 0.0, resp: 1.0, desc });
        }
        // Genuine 6-point cluster with consistent (+4, +6) translation.
        for (i, &(x, y)) in genuine.iter().enumerate() {
            let mut desc = [0.0; DESC_DIM];
            desc[i + 10] = 1.0;
            p_kp.push(Keypoint { x, y, scale: 1.5, ori: 0.0, resp: 1.0, desc });
            r_kp.push(Keypoint { x: x + 4.0, y: y + 6.0, scale: 1.5, ori: 0.0, resp: 1.0, desc });
        }
        assert_eq!(match_features(&Features { kp: p_kp }, &Features { kp: r_kp }), 6);
    }

    #[test]
    fn quality_penalizes_tiny_single_block_coverage() {
        let ridge = |x: usize| match x % 4 {
            0 => 0.0,
            1 => 2.0,
            2 => 0.0,
            _ => -2.0,
        };
        let mut single = Frame { px: [0.0; PM_N] };
        for y in 0..8 {
            for x in 0..8 {
                single.px[y * PM_W + x] = ridge(x);
            }
        }
        assert!(quality(&single) > 0.0 && quality(&single) < 0.2);

        let mut full = Frame { px: [0.0; PM_N] };
        for y in 0..PM_H {
            for x in 0..PM_W {
                full.px[y * PM_W + x] = ridge(x);
            }
        }
        assert!(quality(&full) > 0.9);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_nn_matches_scalar_nn_including_tail() {
        if !(std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma"))
        {
            return;
        }
        for (pn_len, rn_len) in [(13, 13), (14, 14), (15, 15), (16, 11), (3, 2)] {
            let mut probe = grid(0.0, 0.0, 0);
            let mut reference = grid(3.0, -2.0, 0);
            probe.kp.truncate(pn_len);
            reference.kp.truncate(rn_len);
            for (idx, kp) in reference.kp.iter_mut().enumerate() {
                kp.desc[(idx * 7 + 3) % DESC_DIM] += 0.15;
            }

            let rn = reference.kp.len();
            let (mut r_nn_s, mut r_b_s, mut r_s_s, mut p_nn_s) = (
                vec![0usize; rn],
                vec![f32::MAX; rn],
                vec![f32::MAX; rn],
                Vec::new(),
            );
            compute_nn_scalar(
                &probe.kp,
                &reference.kp,
                &mut r_nn_s,
                &mut r_b_s,
                &mut r_s_s,
                &mut p_nn_s,
            );

            let (mut r_nn_a, mut r_b_a, mut r_s_a, mut p_nn_a) = (
                vec![0usize; rn],
                vec![f32::MAX; rn],
                vec![f32::MAX; rn],
                Vec::new(),
            );
            unsafe {
                compute_nn_avx2(
                    &probe.kp,
                    &reference.kp,
                    &mut r_nn_a,
                    &mut r_b_a,
                    &mut r_s_a,
                    &mut p_nn_a,
                );
            }

            assert_eq!(r_nn_s, r_nn_a, "pn={pn_len} rn={rn_len}");
            assert_eq!(p_nn_s.len(), p_nn_a.len());
            for j in 0..rn {
                assert!((r_b_s[j] - r_b_a[j]).abs() < 1e-5);
                assert!((r_s_s[j] - r_s_a[j]).abs() < 1e-5);
            }
            for i in 0..p_nn_s.len() {
                assert_eq!(p_nn_s[i].bj, p_nn_a[i].bj);
                assert!((p_nn_s[i].best - p_nn_a[i].best).abs() < 1e-5);
                assert!((p_nn_s[i].second - p_nn_a[i].second).abs() < 1e-5);
            }
        }

        // Also exercise multi-tile L1D blocking (rn > REF_TILE = 36) with both i and j tails.
        let make_many = |count: usize, seed0: u32| -> Vec<Keypoint> {
            let mut state = seed0;
            (0..count)
                .map(|idx| {
                    let mut desc = [0.0f32; DESC_DIM];
                    let mut n2 = 0.0f32;
                    for d in &mut desc {
                        state ^= state << 13;
                        state ^= state >> 17;
                        state ^= state << 5;
                        let v = (state & 0xff) as f32;
                        *d = v;
                        n2 += v * v;
                    }
                    let inv = n2.sqrt().recip();
                    for d in &mut desc {
                        *d *= inv;
                    }
                    Keypoint {
                        x: (idx % 50) as f32 + 5.0,
                        y: (idx / 50) as f32 * 10.0 + 5.0,
                        scale: 1.5,
                        ori: 0.0,
                        resp: 1.0,
                        desc,
                    }
                })
                .collect()
        };
        let many_p = make_many(41, 0x1357_9bdf);
        let mut many_r = make_many(77, 0x2468_ace1);
        for k in 0..8 {
            many_r[k * 9 + 2].desc = many_p[k * 5 + 1].desc;
        }
        let (mut r_nn_s, mut r_b_s, mut r_s_s, mut p_nn_s) = (
            vec![0usize; many_r.len()],
            vec![f32::MAX; many_r.len()],
            vec![f32::MAX; many_r.len()],
            Vec::new(),
        );
        compute_nn_scalar(&many_p, &many_r, &mut r_nn_s, &mut r_b_s, &mut r_s_s, &mut p_nn_s);
        let (mut r_nn_a, mut r_b_a, mut r_s_a, mut p_nn_a) = (
            vec![0usize; many_r.len()],
            vec![f32::MAX; many_r.len()],
            vec![f32::MAX; many_r.len()],
            Vec::new(),
        );
        unsafe {
            compute_nn_avx2(&many_p, &many_r, &mut r_nn_a, &mut r_b_a, &mut r_s_a, &mut p_nn_a);
        }
        assert_eq!(r_nn_s, r_nn_a);
        assert_eq!(p_nn_s.len(), p_nn_a.len());
        for j in 0..many_r.len() {
            assert!((r_b_s[j] - r_b_a[j]).abs() < 1e-5);
            assert!((r_s_s[j] - r_s_a[j]).abs() < 1e-5);
        }
        for i in 0..p_nn_s.len() {
            assert_eq!(p_nn_s[i].bj, p_nn_a[i].bj);
            assert!((p_nn_s[i].best - p_nn_a[i].best).abs() < 1e-5);
            assert!((p_nn_s[i].second - p_nn_a[i].second).abs() < 1e-5);
        }

        // Extreme non-unit descriptors must cleanly fall back without overflow.
        let mut extreme = grid(0.0, 0.0, 0);
        for kp in &mut extreme.kp {
            kp.desc = [f32::MAX; DESC_DIM];
        }
        assert_eq!(match_features(&grid(0.0, 0.0, 0), &extreme), 0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_gaussian_blur_matches_scalar_bit_exact() {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return;
        }
        let mut state = 0x51a7_c0de_u32;
        let mut inp = [0.0f32; PM_N];
        for px in &mut inp {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *px = ((state & 0xfff) as f32) * 0.01 - 20.0;
        }
        for sigma in [1.0f32, 1.2, 1.8, 2.2, 3.0, 4.5, 10.5] {
            let (k, r, klen) = gaussian_blur_kernel(sigma);
            let mut out_s = [0.0f32; PM_N];
            let mut tmp_s = [0.0f32; PM_N];
            let mut out_a = [0.0f32; PM_N];
            let mut tmp_a = [0.0f32; PM_N];
            gaussian_blur_scalar(&inp, &mut out_s, &mut tmp_s, &k, r, klen);
            unsafe {
                gaussian_blur_avx2(&inp, &mut out_a, &mut tmp_a, &k, r, klen);
            }
            for i in 0..PM_N {
                assert_eq!(
                    out_s[i].to_bits(),
                    out_a[i].to_bits(),
                    "sigma={sigma} pixel={i}: scalar={} avx2={}",
                    out_s[i],
                    out_a[i]
                );
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_compute_descriptor_matches_scalar_bit_exact() {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return;
        }
        let mut state = 0x9e37_79b9_u32;
        let mut mag = [0.0f32; PM_N];
        let mut ang = [0.0f32; PM_N];
        for i in 0..PM_N {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            mag[i] = ((state & 0xfff) as f32) * 0.005;
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            ang[i] = (((state & 0xffff) as f32) / 65535.0) * (2.0 * PI) - PI;
        }
        let oris = [-0.15f32, 0.0, 0.37, PI * 0.5, 2.31, PI, 4.71, 2.0 * PI - 0.01, 2.0 * PI + 0.12];
        for (idx, (&scale, &ori)) in [1.2f32, 1.6, 2.2, 3.0]
            .iter()
            .cycle()
            .zip(oris.iter())
            .enumerate()
        {
            let base = Keypoint {
                x: 8.0 + (idx as f32 * 5.7) % 48.0,
                y: 8.0 + (idx as f32 * 7.3) % 64.0,
                scale,
                ori,
                resp: 1.0,
                desc: [0.0; DESC_DIM],
            };
            let mut kp_s = base;
            let mut kp_a = base;
            compute_descriptor_core(&mag, &ang, &mut kp_s, floor_cell_scalar, trunc_bin_scalar);
            unsafe {
                compute_descriptor_avx2(&mag, &ang, &mut kp_a);
            }
            for k in 0..DESC_DIM {
                assert_eq!(
                    kp_s.desc[k].to_bits(),
                    kp_a.desc[k].to_bits(),
                    "scale={scale} ori={ori} dim={k}: scalar={} avx2={}",
                    kp_s.desc[k],
                    kp_a.desc[k]
                );
            }
        }
    }
}

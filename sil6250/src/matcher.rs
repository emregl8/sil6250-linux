// SPDX-License-Identifier: GPL-2.0
//! NCC-based frame matcher for the SIL6250 64×80 sensor.

use crate::engine::IMG_SIZE;
use zeroize::{Zeroize, Zeroizing};

pub const PM_W: usize = 64;
pub const PM_H: usize = 80;
pub const PM_N: usize = PM_W * PM_H; // 5120

/// Destriped, locally-normalized frame ready for matching.
#[repr(align(64))]
pub struct Frame {
    pub px: [f32; PM_N],
}

impl Drop for Frame {
    fn drop(&mut self) {
        self.px.zeroize();
    }
}

impl Frame {
    /// Destripe and locally normalize a raw 8-bit frame.
    pub fn from_raw(raw: &[u8; IMG_SIZE]) -> Self {
        let mut tmp = Zeroizing::new([0f32; PM_N]);
        let mut ds = Zeroizing::new([0f32; PM_N]);

        // Per-column mean subtraction (removes vertical-coherent fixed-pattern noise).
        for x in 0..PM_W {
            let sum: f64 = (0..PM_H).map(|y| raw[y * PM_W + x] as f64).sum();
            let cmean = (sum / PM_H as f64) as f32;
            for y in 0..PM_H {
                tmp[y * PM_W + x] = raw[y * PM_W + x] as f32 - cmean;
            }
        }

        // Per-row mean subtraction.
        for y in 0..PM_H {
            let sum: f64 = (0..PM_W).map(|x| tmp[y * PM_W + x] as f64).sum();
            let rmean = (sum / PM_W as f64) as f32;
            for x in 0..PM_W {
                ds[y * PM_W + x] = tmp[y * PM_W + x] - rmean;
            }
        }

        let mut px = [0f32; PM_N];
        local_normalize(&ds, &mut px);
        Frame { px }
    }
}

// ---- local contrast normalization (sigma=6 bandpass) -----------------------

const LN_R: usize = 6;

fn box_blur(inp: &[f32; PM_N], out: &mut [f32; PM_N], r: usize) {
    let inv = (1.0f32 / (2 * r + 1) as f32) as f64;
    let mut tmp = Zeroizing::new([0f32; PM_N]);

    // Along y (axis 0), O(N) sliding window with zero-padded borders.
    for x in 0..PM_W {
        let mut s = 0.0f64;
        let init_end = r.min(PM_H - 1);
        for y in 0..=init_end {
            s += inp[y * PM_W + x] as f64;
        }
        for y in 0..PM_H {
            tmp[y * PM_W + x] = (s * inv) as f32;
            if y >= r {
                s -= inp[(y - r) * PM_W + x] as f64;
            }
            let add_y = y + r + 1;
            if add_y < PM_H {
                s += inp[add_y * PM_W + x] as f64;
            }
        }
    }

    // Along x (axis 1), O(N) sliding window with zero-padded borders.
    for y in 0..PM_H {
        let row = &tmp[y * PM_W..(y + 1) * PM_W];
        let dst = &mut out[y * PM_W..(y + 1) * PM_W];
        let mut s = 0.0f64;
        let init_end = r.min(PM_W - 1);
        for &v in &row[..=init_end] {
            s += v as f64;
        }
        for x in 0..PM_W {
            dst[x] = (s * inv) as f32;
            if x >= r {
                s -= row[x - r] as f64;
            }
            let add_x = x + r + 1;
            if add_x < PM_W {
                s += row[add_x] as f64;
            }
        }
    }
}

fn local_normalize(inp: &[f32; PM_N], out: &mut [f32; PM_N]) {
    let mut mean = Zeroizing::new([0f32; PM_N]);
    let mut cen = Zeroizing::new([0f32; PM_N]);
    let mut sq = Zeroizing::new([0f32; PM_N]);
    let mut var = Zeroizing::new([0f32; PM_N]);

    box_blur(inp, &mut mean, LN_R);
    for i in 0..PM_N {
        cen[i] = inp[i] - mean[i];
        sq[i] = cen[i] * cen[i];
    }
    box_blur(&sq, &mut var, LN_R);
    for i in 0..PM_N {
        let sd = if var[i] > 1e-6 { var[i].sqrt() } else { 1e-3 };
        out[i] = cen[i] / sd;
    }
}

// ---- NCC matching ----------------------------------------------------------

const SAT_W: usize = PM_W + 1;
const SAT_H: usize = PM_H + 1;
const SAT_N: usize = SAT_W * SAT_H;

fn build_sat(px: &[f32; PM_N], sat1: &mut [f64; SAT_N], sat2: &mut [f64; SAT_N]) {
    sat1[..SAT_W].fill(0.0);
    sat2[..SAT_W].fill(0.0);
    for y in 0..PM_H {
        let mut row1 = 0.0f64;
        let mut row2 = 0.0f64;
        let prev = y * SAT_W;
        let cur = (y + 1) * SAT_W;
        sat1[cur] = 0.0;
        sat2[cur] = 0.0;
        let src = &px[y * PM_W..(y + 1) * PM_W];
        for x in 0..PM_W {
            let v = src[x] as f64;
            row1 += v;
            row2 += v * v;
            sat1[cur + x + 1] = sat1[prev + x + 1] + row1;
            sat2[cur + x + 1] = sat2[prev + x + 1] + row2;
        }
    }
}

#[inline(always)]
fn sat_rect(sat: &[f64; SAT_N], x0: usize, y0: usize, x1: usize, y1: usize) -> f64 {
    sat[y1 * SAT_W + x1] - sat[y0 * SAT_W + x1] - sat[y1 * SAT_W + x0] + sat[y0 * SAT_W + x0]
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn dot_rect_avx2(
    a: &[f32; PM_N],
    b: &[f32; PM_N],
    ax0: usize,
    ay0: usize,
    bx0: usize,
    by0: usize,
    w: usize,
    h: usize,
) -> f64 {
    use std::arch::x86_64::*;

    let mut acc0 = _mm256_setzero_pd();
    let mut acc1 = _mm256_setzero_pd();
    let mut tail = 0.0f64;
    let a_base = a.as_ptr();
    let b_base = b.as_ptr();
    for row in 0..h {
        let pa = a_base.add((ay0 + row) * PM_W + ax0);
        let pb = b_base.add((by0 + row) * PM_W + bx0);
        let mut x = 0usize;
        while x + 8 <= w {
            let a0 = _mm256_cvtps_pd(_mm_loadu_ps(pa.add(x)));
            let b0 = _mm256_cvtps_pd(_mm_loadu_ps(pb.add(x)));
            acc0 = _mm256_fmadd_pd(a0, b0, acc0);
            let a1 = _mm256_cvtps_pd(_mm_loadu_ps(pa.add(x + 4)));
            let b1 = _mm256_cvtps_pd(_mm_loadu_ps(pb.add(x + 4)));
            acc1 = _mm256_fmadd_pd(a1, b1, acc1);
            x += 8;
        }
        if x + 4 <= w {
            let a0 = _mm256_cvtps_pd(_mm_loadu_ps(pa.add(x)));
            let b0 = _mm256_cvtps_pd(_mm_loadu_ps(pb.add(x)));
            acc0 = _mm256_fmadd_pd(a0, b0, acc0);
            x += 4;
        }
        while x < w {
            tail += (*pa.add(x) as f64) * (*pb.add(x) as f64);
            x += 1;
        }
    }
    let sum = _mm256_add_pd(acc0, acc1);
    let hi = _mm256_extractf128_pd(sum, 1);
    let lo = _mm256_castpd256_pd128(sum);
    let s128 = _mm_add_pd(lo, hi);
    let shuf = _mm_unpackhi_pd(s128, s128);
    _mm_cvtsd_f64(_mm_add_sd(s128, shuf)) + tail
}

fn dot_rect_scalar(
    a: &[f32; PM_N],
    b: &[f32; PM_N],
    ax0: usize,
    ay0: usize,
    bx0: usize,
    by0: usize,
    w: usize,
    h: usize,
) -> f64 {
    let mut sum = 0.0f64;
    for row in 0..h {
        let sa = &a[(ay0 + row) * PM_W + ax0..(ay0 + row) * PM_W + ax0 + w];
        let sb = &b[(by0 + row) * PM_W + bx0..(by0 + row) * PM_W + bx0 + w];
        for (&va, &vb) in sa.iter().zip(sb.iter()) {
            sum += (va as f64) * (vb as f64);
        }
    }
    sum
}

/// Best-shift NCC of `probe` against `reference`.
///
/// Searches integer shifts in `[-max_dx, max_dx] × [-max_dy, max_dy]`.
/// Overlaps smaller than `min_overlap` pixels are skipped.
pub fn best_shift_ncc(
    probe: &Frame,
    reference: &Frame,
    max_dx: i32,
    max_dy: i32,
    min_overlap: i32,
    best_dx: Option<&mut i32>,
    best_dy: Option<&mut i32>,
) -> f32 {
    if max_dx < 0 || max_dy < 0 {
        return -1.0;
    }
    let max_dx = max_dx.min(PM_W as i32 - 1);
    let max_dy = max_dy.min(PM_H as i32 - 1);

    let mut sat_a = Zeroizing::new([0.0f64; SAT_N]);
    let mut sat_a2 = Zeroizing::new([0.0f64; SAT_N]);
    let mut sat_b = Zeroizing::new([0.0f64; SAT_N]);
    let mut sat_b2 = Zeroizing::new([0.0f64; SAT_N]);
    build_sat(&probe.px, &mut sat_a, &mut sat_a2);
    build_sat(&reference.px, &mut sat_b, &mut sat_b2);

    #[cfg(target_arch = "x86_64")]
    let use_avx2 =
        std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma");

    let mut best = -1.0f32;
    let mut bdx = 0i32;
    let mut bdy = 0i32;

    for dy in -max_dy..=max_dy {
        let ay0 = if dy < 0 { (-dy) as usize } else { 0 };
        let ay1 = if dy > 0 { PM_H - dy as usize } else { PM_H };
        if ay1 <= ay0 {
            continue;
        }
        let h = ay1 - ay0;
        let by0 = (ay0 as i32 + dy) as usize;
        let by1 = by0 + h;

        for dx in -max_dx..=max_dx {
            let ax0 = if dx < 0 { (-dx) as usize } else { 0 };
            let ax1 = if dx > 0 { PM_W - dx as usize } else { PM_W };
            if ax1 <= ax0 {
                continue;
            }
            let w = ax1 - ax0;
            let count = (w * h) as i32;
            if count < min_overlap {
                continue;
            }
            let bx0 = (ax0 as i32 + dx) as usize;
            let bx1 = bx0 + w;
            let n = count as f64;
            let sa = sat_rect(&sat_a, ax0, ay0, ax1, ay1);
            let sb = sat_rect(&sat_b, bx0, by0, bx1, by1);
            let qa = sat_rect(&sat_a2, ax0, ay0, ax1, ay1);
            let qb = sat_rect(&sat_b2, bx0, by0, bx1, by1);
            let da = (qa - (sa * sa) / n).max(0.0);
            let db = (qb - (sb * sb) / n).max(0.0);
            let denom = (da * db).sqrt();
            let s = if denom < 1e-9 || da <= 1e-12 * qa || db <= 1e-12 * qb {
                0.0
            } else {
                #[cfg(target_arch = "x86_64")]
                let pab = if use_avx2 {
                    unsafe { dot_rect_avx2(&probe.px, &reference.px, ax0, ay0, bx0, by0, w, h) }
                } else {
                    dot_rect_scalar(&probe.px, &reference.px, ax0, ay0, bx0, by0, w, h)
                };
                #[cfg(not(target_arch = "x86_64"))]
                let pab = dot_rect_scalar(&probe.px, &reference.px, ax0, ay0, bx0, by0, w, h);
                let num = pab - (sa * sb) / n;
                ((num / denom) as f32).clamp(-1.0, 1.0)
            };
            if s > best {
                best = s;
                bdx = dx;
                bdy = dy;
            }
        }
    }
    if let Some(p) = best_dx {
        *p = bdx;
    }
    if let Some(p) = best_dy {
        *p = bdy;
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn box_blur_matches_naive_reference() {
        let mut inp = [0.0f32; PM_N];
        let mut state = 0x1234_5678u32;
        for px in &mut inp {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *px = ((state & 0xff) as f32) - 127.5;
        }
        let mut fast = [0.0f32; PM_N];
        box_blur(&inp, &mut fast, LN_R);

        let inv = 1.0f64 / (2 * LN_R + 1) as f64;
        let mut tmp = [0.0f32; PM_N];
        for x in 0..PM_W {
            for y in 0..PM_H {
                let mut s = 0.0f64;
                let k_start = LN_R.saturating_sub(y);
                let k_end = if y + LN_R < PM_H { 2 * LN_R } else { PM_H - 1 + LN_R - y };
                for k in k_start..=k_end {
                    s += inp[(y + k - LN_R) * PM_W + x] as f64;
                }
                tmp[y * PM_W + x] = (s * inv) as f32;
            }
        }
        for y in 0..PM_H {
            for x in 0..PM_W {
                let mut s = 0.0f64;
                let k_start = LN_R.saturating_sub(x);
                let k_end = if x + LN_R < PM_W { 2 * LN_R } else { PM_W - 1 + LN_R - x };
                for k in k_start..=k_end {
                    s += tmp[y * PM_W + (x + k - LN_R)] as f64;
                }
                let expected = (s * inv) as f32;
                assert!((fast[y * PM_W + x] - expected).abs() < 1e-4);
            }
        }
    }

    #[test]
    fn sat_ncc_matches_naive_two_pass_reference() {
        let mut raw_a = [0u8; IMG_SIZE];
        let mut state = 0xfeed_faceu32;
        for px in &mut raw_a {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *px = state as u8;
        }
        let mut raw_b = [0u8; IMG_SIZE];
        // Shift raw_a by (+5, -4) with noise so best shift is non-zero.
        for y in 0..PM_H {
            for x in 0..PM_W {
                let sy = (y as i32 + 4).clamp(0, PM_H as i32 - 1) as usize;
                let sx = (x as i32 - 5).clamp(0, PM_W as i32 - 1) as usize;
                raw_b[y * PM_W + x] = raw_a[sy * PM_W + sx].wrapping_add(((x + y) & 3) as u8);
            }
        }
        let fa = Frame::from_raw(&raw_a);
        let fb = Frame::from_raw(&raw_b);

        let naive = |probe: &Frame, reference: &Frame, max_dx: i32, max_dy: i32, min_ov: i32| {
            let mut best = -1.0f32;
            let (mut bdx, mut bdy) = (0, 0);
            for dy in -max_dy..=max_dy {
                for dx in -max_dx..=max_dx {
                    let x0 = if dx < 0 { (-dx) as usize } else { 0 };
                    let x1 = if dx > 0 { PM_W - dx as usize } else { PM_W };
                    let y0 = if dy < 0 { (-dy) as usize } else { 0 };
                    let y1 = if dy > 0 { PM_H - dy as usize } else { PM_H };
                    let cnt = ((x1 - x0) * (y1 - y0)) as i32;
                    if cnt < min_ov {
                        continue;
                    }
                    let (mut sa, mut sb) = (0.0f64, 0.0f64);
                    for y in y0..y1 {
                        for x in x0..x1 {
                            sa += probe.px[y * PM_W + x] as f64;
                            sb += reference.px[((y as i32 + dy) as usize) * PM_W
                                + (x as i32 + dx) as usize] as f64;
                        }
                    }
                    let (ma, mb) = (sa / cnt as f64, sb / cnt as f64);
                    let (mut num, mut da, mut db) = (0.0f64, 0.0f64, 0.0f64);
                    for y in y0..y1 {
                        for x in x0..x1 {
                            let a = probe.px[y * PM_W + x] as f64 - ma;
                            let b = reference.px[((y as i32 + dy) as usize) * PM_W
                                + (x as i32 + dx) as usize] as f64
                                - mb;
                            num += a * b;
                            da += a * a;
                            db += b * b;
                        }
                    }
                    let denom = (da * db).sqrt();
                    let s = if denom < 1e-9 { 0.0 } else { (num / denom) as f32 };
                    if s > best {
                        best = s;
                        bdx = dx;
                        bdy = dy;
                    }
                }
            }
            (best, bdx, bdy)
        };

        let (exp_s, exp_dx, exp_dy) = naive(&fa, &fb, 14, 14, 1200);
        let (mut got_dx, mut got_dy) = (0, 0);
        let got_s = best_shift_ncc(&fa, &fb, 14, 14, 1200, Some(&mut got_dx), Some(&mut got_dy));
        assert_eq!((got_dx, got_dy), (exp_dx, exp_dy));
        assert!((got_s - exp_s).abs() < 1e-5, "got={got_s} exp={exp_s}");

        // Large constant frames must cleanly yield 0.0 without catastrophic cancellation.
        let flat = Frame { px: [100.0; PM_N] };
        assert_eq!(best_shift_ncc(&flat, &fa, 4, 4, 1200, None, None), 0.0);
        assert_eq!(best_shift_ncc(&flat, &flat, 4, 4, 1200, None, None), 0.0);
    }

    #[test]
    fn extreme_shift_bounds_do_not_panic() {
        let frame = Frame { px: [0.0; PM_N] };

        assert_eq!(
            best_shift_ncc(&frame, &frame, i32::MAX, i32::MAX, PM_N as i32 + 1, None, None),
            -1.0
        );
        assert_eq!(best_shift_ncc(&frame, &frame, -1, 1, 1, None, None), -1.0);
        assert_eq!(best_shift_ncc(&frame, &frame, i32::MIN, 1, 1, None, None), -1.0);
    }
}

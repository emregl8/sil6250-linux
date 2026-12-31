// SPDX-License-Identifier: GPL-2.0
//! Synthetic fingers: a ridge pattern grown from seeded noise by oriented
//! filtering, and sensor-sized presses with random placement and noise.

use sil6250::{IMG_H, IMG_SIZE, IMG_W};

const SIDE: usize = 176;
const RIDGE_PERIOD: f32 = 8.0;

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn unit(&mut self) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 40) as f32 / (1u64 << 24) as f32
    }

    pub fn range(&mut self, low: f32, high: f32) -> f32 {
        low + (high - low) * self.unit()
    }
}

pub struct Finger(Vec<f32>);

impl Finger {
    pub fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let mut map: Vec<f32> = (0..SIDE * SIDE).map(|_| rng.range(-1.0, 1.0)).collect();
        let (cx, cy) = (SIDE as f32 * rng.range(0.35, 0.65), SIDE as f32 * rng.range(0.35, 0.65));
        let (base, bend, swirl) = (rng.range(0.0, 3.1), rng.range(0.6, 1.4), rng.range(-0.012, 0.012));
        const R: i32 = 7;
        for _ in 0..7 {
            let mut next = vec![0f32; SIDE * SIDE];
            for y in 0..SIDE as i32 {
                for x in 0..SIDE as i32 {
                    let (dx, dy) = (x as f32 - cx, y as f32 - cy);
                    let theta = base + bend * (dx * 0.021).sin() + (dy * 0.017).cos() + swirl * (dx + dy);
                    let (s, c) = theta.sin_cos();
                    let mut sum = 0.0;
                    for v in -R..=R {
                        for u in -R..=R {
                            let (sx, sy) = (x + u, y + v);
                            if sx < 0 || sy < 0 || sx >= SIDE as i32 || sy >= SIDE as i32 {
                                continue;
                            }
                            let across = u as f32 * c + v as f32 * s;
                            let weight = (-((u * u + v * v) as f32) / 18.0).exp()
                                * (std::f32::consts::TAU * across / RIDGE_PERIOD).cos();
                            sum += weight * map[sy as usize * SIDE + sx as usize];
                        }
                    }
                    next[y as usize * SIDE + x as usize] = sum.clamp(-3.0, 3.0) / 3.0;
                }
            }
            map = next;
        }
        Finger(map)
    }

    fn at(&self, x: f32, y: f32) -> f32 {
        let x = x.clamp(0.0, (SIDE - 2) as f32);
        let y = y.clamp(0.0, (SIDE - 2) as f32);
        let (ix, iy) = (x as usize, y as usize);
        let (fx, fy) = (x - ix as f32, y - iy as f32);
        let p = |dx: usize, dy: usize| self.0[(iy + dy) * SIDE + ix + dx];
        (p(0, 0) * (1.0 - fx) + p(1, 0) * fx) * (1.0 - fy) + (p(0, 1) * (1.0 - fx) + p(1, 1) * fx) * fy
    }

    /// One touch: placement differs per press, pixel noise per image.
    pub fn press(&self, press: &mut Rng, noise: &mut Rng) -> [u8; IMG_SIZE] {
        let (dx, dy) = (press.range(-15.0, 15.0), press.range(-15.0, 15.0));
        let (s, c) = press.range(-0.22, 0.22).sin_cos();
        let gain = press.range(38.0, 55.0);
        let mut img = [0u8; IMG_SIZE];
        for y in 0..IMG_H {
            for x in 0..IMG_W {
                let (u, v) = (x as f32 - IMG_W as f32 / 2.0, y as f32 - IMG_H as f32 / 2.0);
                let sx = SIDE as f32 / 2.0 + dx + u * c - v * s;
                let sy = SIDE as f32 / 2.0 + dy + u * s + v * c;
                let value = 128.0 + gain * self.at(sx, sy) + noise.range(-5.0, 5.0);
                img[y * IMG_W + x] = value.clamp(0.0, 255.0) as u8;
            }
        }
        img
    }
}

/// Image of an uncovered sensor.
pub fn empty(noise: &mut Rng) -> [u8; IMG_SIZE] {
    let mut img = [0u8; IMG_SIZE];
    img.fill_with(|| noise.range(126.0, 130.0) as u8);
    img
}

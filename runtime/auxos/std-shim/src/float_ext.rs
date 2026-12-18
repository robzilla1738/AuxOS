//! Inherent-style `f32`/`f64` math methods normally supplied by `std`.
//!
//! `core` exposes only the basic IEEE operations; the full transcendental surface lives in
//! `std` and is implemented here over the pinned pure-Rust `rune-libm` crate. Rune's staged
//! crates import this trait with `use std::float_ext::FloatExt as _;`.

use rune_libm as m;

pub trait FloatExt: Sized {
    fn floor(self) -> Self;
    fn ceil(self) -> Self;
    fn round(self) -> Self;
    fn round_ties_even(self) -> Self;
    fn trunc(self) -> Self;
    fn fract(self) -> Self;
    fn mul_add(self, a: Self, b: Self) -> Self;
    fn div_euclid(self, rhs: Self) -> Self;
    fn rem_euclid(self, rhs: Self) -> Self;
    fn powi(self, n: i32) -> Self;
    fn powf(self, n: Self) -> Self;
    fn sqrt(self) -> Self;
    fn exp(self) -> Self;
    fn exp2(self) -> Self;
    fn ln(self) -> Self;
    fn log(self, base: Self) -> Self;
    fn log2(self) -> Self;
    fn log10(self) -> Self;
    fn abs_sub(self, other: Self) -> Self;
    fn cbrt(self) -> Self;
    fn hypot(self, other: Self) -> Self;
    fn sin(self) -> Self;
    fn cos(self) -> Self;
    fn tan(self) -> Self;
    fn asin(self) -> Self;
    fn acos(self) -> Self;
    fn atan(self) -> Self;
    fn atan2(self, other: Self) -> Self;
    fn sin_cos(self) -> (Self, Self);
    fn exp_m1(self) -> Self;
    fn ln_1p(self) -> Self;
    fn sinh(self) -> Self;
    fn cosh(self) -> Self;
    fn tanh(self) -> Self;
    fn asinh(self) -> Self;
    fn acosh(self) -> Self;
    fn atanh(self) -> Self;
}

impl FloatExt for f32 {
    fn floor(self) -> f32 {
        m::floorf(self)
    }
    fn ceil(self) -> f32 {
        m::ceilf(self)
    }
    fn round(self) -> f32 {
        m::roundf(self)
    }
    fn round_ties_even(self) -> f32 {
        m::roundevenf(self)
    }
    fn trunc(self) -> f32 {
        m::truncf(self)
    }
    fn fract(self) -> f32 {
        self - m::truncf(self)
    }
    fn mul_add(self, a: f32, b: f32) -> f32 {
        m::fmaf(self, a, b)
    }
    fn div_euclid(self, rhs: f32) -> f32 {
        let q = m::truncf(self / rhs);
        if m::fabsf(self % rhs) < m::fabsf(rhs) {
            q
        } else {
            q - if (self > 0.0) == (rhs > 0.0) {
                1.0
            } else {
                -1.0
            }
        }
    }
    fn rem_euclid(self, rhs: f32) -> f32 {
        let r = self % rhs;
        if r < 0.0 { r + m::fabsf(rhs) } else { r }
    }
    fn powi(self, n: i32) -> f32 {
        m::powf(self, n as f32)
    }
    fn powf(self, n: f32) -> f32 {
        m::powf(self, n)
    }
    fn sqrt(self) -> f32 {
        m::sqrtf(self)
    }
    fn exp(self) -> f32 {
        m::expf(self)
    }
    fn exp2(self) -> f32 {
        m::exp2f(self)
    }
    fn ln(self) -> f32 {
        m::lnf(self)
    }
    fn log(self, base: f32) -> f32 {
        m::lnf(self) / m::lnf(base)
    }
    fn log2(self) -> f32 {
        m::log2f(self)
    }
    fn log10(self) -> f32 {
        m::log10f(self)
    }
    fn abs_sub(self, other: f32) -> f32 {
        if self <= other { 0.0 } else { self - other }
    }
    fn cbrt(self) -> f32 {
        m::cbrtf(self)
    }
    fn hypot(self, other: f32) -> f32 {
        m::hypotf(self, other)
    }
    fn sin(self) -> f32 {
        m::sinf(self)
    }
    fn cos(self) -> f32 {
        m::cosf(self)
    }
    fn tan(self) -> f32 {
        m::tanf(self)
    }
    fn asin(self) -> f32 {
        m::asinf(self)
    }
    fn acos(self) -> f32 {
        m::acosf(self)
    }
    fn atan(self) -> f32 {
        m::atanf(self)
    }
    fn atan2(self, other: f32) -> f32 {
        m::atan2f(self, other)
    }
    fn sin_cos(self) -> (f32, f32) {
        m::sincosf(self)
    }
    fn exp_m1(self) -> f32 {
        m::expm1f(self)
    }
    fn ln_1p(self) -> f32 {
        m::log1pf(self)
    }
    fn sinh(self) -> f32 {
        m::sinhf(self)
    }
    fn cosh(self) -> f32 {
        m::coshf(self)
    }
    fn tanh(self) -> f32 {
        m::tanhf(self)
    }
    fn asinh(self) -> f32 {
        if self.is_infinite() {
            self
        } else {
            m::lnf(self + m::sqrtf(self * self + 1.0))
        }
    }
    fn acosh(self) -> f32 {
        if self < 1.0 {
            f32::NAN
        } else {
            m::lnf(self + m::sqrtf(self * self - 1.0))
        }
    }
    fn atanh(self) -> f32 {
        if m::fabsf(self) > 1.0 {
            f32::NAN
        } else {
            0.5 * m::lnf((1.0 + self) / (1.0 - self))
        }
    }
}

impl FloatExt for f64 {
    fn floor(self) -> f64 {
        m::floor(self)
    }
    fn ceil(self) -> f64 {
        m::ceil(self)
    }
    fn round(self) -> f64 {
        m::round(self)
    }
    fn round_ties_even(self) -> f64 {
        m::roundeven(self)
    }
    fn trunc(self) -> f64 {
        m::trunc(self)
    }
    fn fract(self) -> f64 {
        self - m::trunc(self)
    }
    fn mul_add(self, a: f64, b: f64) -> f64 {
        m::fma(self, a, b)
    }
    fn div_euclid(self, rhs: f64) -> f64 {
        let q = m::trunc(self / rhs);
        if m::fabs(self % rhs) < m::fabs(rhs) {
            q
        } else {
            q - if (self > 0.0) == (rhs > 0.0) {
                1.0
            } else {
                -1.0
            }
        }
    }
    fn rem_euclid(self, rhs: f64) -> f64 {
        let r = self % rhs;
        if r < 0.0 { r + m::fabs(rhs) } else { r }
    }
    fn powi(self, n: i32) -> f64 {
        m::pow(self, n as f64)
    }
    fn powf(self, n: f64) -> f64 {
        m::pow(self, n)
    }
    fn sqrt(self) -> f64 {
        m::sqrt(self)
    }
    fn exp(self) -> f64 {
        m::exp(self)
    }
    fn exp2(self) -> f64 {
        m::exp2(self)
    }
    fn ln(self) -> f64 {
        m::ln(self)
    }
    fn log(self, base: f64) -> f64 {
        m::ln(self) / m::ln(base)
    }
    fn log2(self) -> f64 {
        m::log2(self)
    }
    fn log10(self) -> f64 {
        m::log10(self)
    }
    fn abs_sub(self, other: f64) -> f64 {
        if self <= other { 0.0 } else { self - other }
    }
    fn cbrt(self) -> f64 {
        m::cbrt(self)
    }
    fn hypot(self, other: f64) -> f64 {
        m::hypot(self, other)
    }
    fn sin(self) -> f64 {
        m::sin(self)
    }
    fn cos(self) -> f64 {
        m::cos(self)
    }
    fn tan(self) -> f64 {
        m::tan(self)
    }
    fn asin(self) -> f64 {
        m::asin(self)
    }
    fn acos(self) -> f64 {
        m::acos(self)
    }
    fn atan(self) -> f64 {
        m::atan(self)
    }
    fn atan2(self, other: f64) -> f64 {
        m::atan2(self, other)
    }
    fn sin_cos(self) -> (f64, f64) {
        m::sincos(self)
    }
    fn exp_m1(self) -> f64 {
        m::expm1(self)
    }
    fn ln_1p(self) -> f64 {
        m::log1p(self)
    }
    fn sinh(self) -> f64 {
        m::sinh(self)
    }
    fn cosh(self) -> f64 {
        m::cosh(self)
    }
    fn tanh(self) -> f64 {
        m::tanh(self)
    }
    fn asinh(self) -> f64 {
        if self.is_infinite() {
            self
        } else {
            m::ln(self + m::sqrt(self * self + 1.0))
        }
    }
    fn acosh(self) -> f64 {
        if self < 1.0 {
            f64::NAN
        } else {
            m::ln(self + m::sqrt(self * self - 1.0))
        }
    }
    fn atanh(self) -> f64 {
        if m::fabs(self) > 1.0 {
            f64::NAN
        } else {
            0.5 * m::ln((1.0 + self) / (1.0 - self))
        }
    }
}

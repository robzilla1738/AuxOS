//! Monotonic and deterministic system clocks backed by the AuxOS `SYS_CLOCK_NS` syscall.

pub use core::time::Duration;

use core::fmt;
use core::ops::{Add, AddAssign, Sub, SubAssign};

use crate::auxos_sys;

const NANOS_PER_SEC: u64 = 1_000_000_000;

fn duration_from_nanos(nanos: u64) -> Duration {
    Duration::new(nanos / NANOS_PER_SEC, (nanos % NANOS_PER_SEC) as u32)
}

fn nanos_from_duration(dur: Duration) -> u128 {
    u128::from(dur.as_secs()) * u128::from(NANOS_PER_SEC) + u128::from(dur.subsec_nanos())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant {
    nanos: u64,
}

impl Instant {
    pub fn now() -> Self {
        Self {
            nanos: auxos_sys::clock_ns(),
        }
    }
    pub fn elapsed(&self) -> Duration {
        Self::now().saturating_duration_since(*self)
    }
    pub fn duration_since(&self, earlier: Instant) -> Duration {
        self.checked_duration_since(earlier)
            .unwrap_or(Duration::ZERO)
    }
    pub fn saturating_duration_since(&self, earlier: Instant) -> Duration {
        self.checked_duration_since(earlier)
            .unwrap_or(Duration::ZERO)
    }
    pub fn checked_duration_since(&self, earlier: Instant) -> Option<Duration> {
        self.nanos
            .checked_sub(earlier.nanos)
            .map(duration_from_nanos)
    }
    pub fn checked_add(&self, duration: Duration) -> Option<Instant> {
        let delta = nanos_from_duration(duration);
        let nanos = u128::from(self.nanos).checked_add(delta)?;
        if nanos > u128::from(u64::MAX) {
            None
        } else {
            Some(Self {
                nanos: nanos as u64,
            })
        }
    }
    pub fn checked_sub(&self, duration: Duration) -> Option<Instant> {
        let delta = nanos_from_duration(duration);
        let nanos = u128::from(self.nanos).checked_sub(delta)?;
        Some(Self {
            nanos: nanos as u64,
        })
    }
}

impl Add<Duration> for Instant {
    type Output = Instant;
    fn add(self, rhs: Duration) -> Instant {
        self.checked_add(rhs).unwrap_or(self)
    }
}
impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, rhs: Duration) {
        *self = *self + rhs;
    }
}
impl Sub<Duration> for Instant {
    type Output = Instant;
    fn sub(self, rhs: Duration) -> Instant {
        self.checked_sub(rhs).unwrap_or(self)
    }
}
impl SubAssign<Duration> for Instant {
    fn sub_assign(&mut self, rhs: Duration) {
        *self = *self - rhs;
    }
}
impl Sub<Instant> for Instant {
    type Output = Duration;
    fn sub(self, rhs: Instant) -> Duration {
        self.duration_since(rhs)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemTime {
    nanos: u64,
}

pub const UNIX_EPOCH: SystemTime = SystemTime { nanos: 0 };

impl SystemTime {
    pub const MAX: SystemTime = SystemTime { nanos: u64::MAX };
    pub const MIN: SystemTime = SystemTime { nanos: 0 };
    pub fn now() -> SystemTime {
        // Release 0 UI layout/paint consults only the monotonic clock. A wall clock arrives with
        // the Release 1 time service; until then this returns the monotonic epoch elapsed value.
        SystemTime {
            nanos: auxos_sys::clock_ns(),
        }
    }
    pub fn duration_since(&self, earlier: SystemTime) -> Result<Duration, SystemTimeError> {
        match self.nanos.checked_sub(earlier.nanos) {
            Some(delta) => Ok(duration_from_nanos(delta)),
            None => Err(SystemTimeError(duration_from_nanos(
                earlier.nanos - self.nanos,
            ))),
        }
    }
    pub fn elapsed(&self) -> Result<Duration, SystemTimeError> {
        SystemTime::now().duration_since(*self)
    }
    pub fn checked_add(&self, duration: Duration) -> Option<SystemTime> {
        let delta = nanos_from_duration(duration);
        let nanos = u128::from(self.nanos).checked_add(delta)?;
        if nanos > u128::from(u64::MAX) {
            None
        } else {
            Some(SystemTime {
                nanos: nanos as u64,
            })
        }
    }
    pub fn checked_sub(&self, duration: Duration) -> Option<SystemTime> {
        let delta = nanos_from_duration(duration);
        let nanos = u128::from(self.nanos).checked_sub(delta)?;
        Some(SystemTime {
            nanos: nanos as u64,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemTimeError(Duration);

impl SystemTimeError {
    pub fn duration(&self) -> Duration {
        self.0
    }
}

impl fmt::Display for SystemTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "second time provided was later than self")
    }
}

impl core::error::Error for SystemTimeError {}

impl fmt::Debug for SystemTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemTime")
            .field("nanos", &self.nanos)
            .finish()
    }
}

impl Add<Duration> for SystemTime {
    type Output = SystemTime;
    fn add(self, rhs: Duration) -> SystemTime {
        self.checked_add(rhs).unwrap_or(self)
    }
}
impl Sub<Duration> for SystemTime {
    type Output = SystemTime;
    fn sub(self, rhs: Duration) -> SystemTime {
        self.checked_sub(rhs).unwrap_or(self)
    }
}
impl Sub<SystemTime> for SystemTime {
    type Output = Duration;
    fn sub(self, rhs: SystemTime) -> Duration {
        self.duration_since(rhs).unwrap_or(Duration::ZERO)
    }
}

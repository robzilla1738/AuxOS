//! AuxOS PORT replacement for upstream `procwatch` RSS/CPU telemetry.
//!
//! The Rune lower-layer crates compile heap-gauge instrumentation into their data structures.
//! On AuxOS Release 0 there is no host process telemetry service; gauges are compiled out of
//! release builds (matching upstream's release behavior), and the accounting bridge exposes the
//! same API with zero host calls. Task-accounting counters arrive with Release 1 `SERV`.

#![no_std]

extern crate alloc as alloc_crate;

use alloc_crate::vec::Vec;

pub const GAUGES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GaugeKind {
    External,
    Heap,
}

pub struct Gauge {
    name: &'static str,
    kind: GaugeKind,
}

impl Gauge {
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            kind: GaugeKind::External,
        }
    }
    pub const fn heap(name: &'static str) -> Self {
        Self {
            name,
            kind: GaugeKind::Heap,
        }
    }
    pub fn name(&self) -> &'static str {
        self.name
    }
    pub const fn kind(&self) -> GaugeKind {
        self.kind
    }
    pub fn get(&self) -> i64 {
        0
    }
    pub fn add(&'static self, _bytes: usize) {}
    pub fn sub(&'static self, _bytes: usize) {}
    pub fn set(&'static self, _bytes: usize) {}
    pub fn track(&'static self, _bytes: usize) -> Lease {
        Lease::empty(self)
    }
}

impl core::fmt::Debug for Gauge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Gauge")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish()
    }
}

pub struct Lease {
    gauge: &'static Gauge,
    bytes: usize,
}

impl Lease {
    pub const fn empty(gauge: &'static Gauge) -> Self {
        Self { gauge, bytes: 0 }
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn set(&mut self, bytes: usize) {
        self.bytes = bytes;
    }
}

impl core::fmt::Debug for Lease {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lease")
            .field("gauge", &self.gauge.name())
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.bytes = 0;
    }
}

pub const fn gauges_enabled() -> bool {
    false
}

pub fn gauges() -> Vec<(&'static str, i64)> {
    Vec::new()
}

pub fn external_gauges() -> Vec<(&'static str, i64)> {
    Vec::new()
}

pub mod alloc {
    #[derive(Debug)]
    pub struct Counting;

    impl Counting {
        pub const fn system() -> Self {
            Self
        }
    }

    pub fn thread_allocations() -> u64 {
        0
    }
}

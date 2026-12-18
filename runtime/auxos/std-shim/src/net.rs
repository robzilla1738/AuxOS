//! Minimal `std::net` types for compile-time compatibility; Release 0 UI has no network grant.

use alloc_crate::string::String;
use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv4Addr([u8; 4]);

impl Ipv4Addr {
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }
    pub const fn octets(&self) -> [u8; 4] {
        self.0
    }
    pub fn is_loopback(&self) -> bool {
        self.0[0] == 127
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv6Addr([u8; 16]);

impl Ipv6Addr {
    pub const fn new(segments: [u16; 8]) -> Self {
        let mut bytes = [0u8; 16];
        let mut i = 0;
        while i < 8 {
            bytes[i * 2] = (segments[i] >> 8) as u8;
            bytes[i * 2 + 1] = segments[i] as u8;
            i += 1;
        }
        Self(bytes)
    }
    pub const fn octets(&self) -> [u8; 16] {
        self.0
    }
    pub fn is_loopback(&self) -> bool {
        self.0 == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    }
    pub fn to_ipv4_mapped(&self) -> Option<Ipv4Addr> {
        let prefix = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        if self.0[..12] == prefix {
            Some(Ipv4Addr([self.0[12], self.0[13], self.0[14], self.0[15]]))
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpAddr {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl IpAddr {
    pub fn is_loopback(&self) -> bool {
        match self {
            Self::V4(v4) => v4.is_loopback(),
            Self::V6(v6) => v6.is_loopback(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketAddr {
    ip: IpAddr,
    port: u16,
}

impl SocketAddr {
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
    pub fn ip(&self) -> IpAddr {
        self.ip
    }
    pub fn port(&self) -> u16 {
        self.port
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrParseError;

impl fmt::Display for AddrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid socket address syntax")
    }
}
impl core::error::Error for AddrParseError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    Read,
    Write,
    Both,
}

pub struct TcpListener;
impl TcpListener {
    pub fn bind<T>(_addr: T) -> crate::io::Result<Self> {
        Err(crate::io::Error::from(crate::io::ErrorKind::Unsupported))
    }
    pub fn local_addr(&self) -> crate::io::Result<SocketAddr> {
        Err(crate::io::Error::from(crate::io::ErrorKind::Unsupported))
    }
    pub fn accept(&self) -> crate::io::Result<(TcpStream, SocketAddr)> {
        Err(crate::io::Error::from(crate::io::ErrorKind::Unsupported))
    }
}

pub struct TcpStream;
impl TcpStream {
    pub fn connect<T>(_addr: T) -> crate::io::Result<Self> {
        Err(crate::io::Error::from(crate::io::ErrorKind::Unsupported))
    }
    pub fn shutdown(&self, _how: Shutdown) -> crate::io::Result<()> {
        Err(crate::io::Error::from(crate::io::ErrorKind::Unsupported))
    }
}

pub fn io_error_message(_: &str) -> String {
    String::new()
}

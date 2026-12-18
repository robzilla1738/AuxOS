//! `std::env` compatibility surface for the isolated Release 0 UI process.
//!
//! AuxOS passes no host environment; the bundled font policy is explicit (`system_fonts(false)`).

use alloc_crate::string::String;
use alloc_crate::vec::Vec;
use core::fmt;

use crate::ffi::{OsStr, OsString as OsStringAlias};
use crate::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VarError {
    NotPresent,
    NotUnicode(OsStringAlias),
}

impl fmt::Display for VarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPresent => f.write_str("environment variable not found"),
            Self::NotUnicode(_) => f.write_str("environment variable was not valid unicode"),
        }
    }
}

impl core::error::Error for VarError {}

pub fn var<K: AsRef<OsStr>>(_key: K) -> Result<String, VarError> {
    Err(VarError::NotPresent)
}

pub fn var_os<K: AsRef<OsStr>>(_key: K) -> Option<OsStringAlias> {
    None
}

pub fn set_var<K: AsRef<OsStr>, V: AsRef<OsStr>>(_key: K, _value: V) {}

pub fn remove_var<K: AsRef<OsStr>>(_key: K) {}

pub fn temp_dir() -> PathBuf {
    PathBuf::from("/tmp")
}

pub fn current_dir() -> crate::io::Result<PathBuf> {
    Ok(PathBuf::from("/"))
}

pub fn current_exe() -> crate::io::Result<PathBuf> {
    Err(crate::io::Error::from(crate::io::ErrorKind::Unsupported))
}

pub fn args() -> Args {
    Args {
        inner: Vec::new().into_iter(),
    }
}

pub fn args_os() -> ArgsOs {
    ArgsOs {
        inner: Vec::new().into_iter(),
    }
}

pub struct Args {
    inner: alloc_crate::vec::IntoIter<String>,
}

impl Iterator for Args {
    type Item = String;
    fn next(&mut self) -> Option<String> {
        self.inner.next()
    }
}

pub struct ArgsOs {
    inner: alloc_crate::vec::IntoIter<OsStringAlias>,
}

impl Iterator for ArgsOs {
    type Item = OsStringAlias;
    fn next(&mut self) -> Option<OsStringAlias> {
        self.inner.next()
    }
}

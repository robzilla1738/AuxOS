//! `std::ffi` string and C types.

pub use alloc_crate::ffi::CString;
pub use core::ffi::{
    CStr, c_char, c_int, c_long, c_schar, c_short, c_uchar, c_uint, c_ulong, c_ushort, c_void,
};

use alloc_crate::borrow::ToOwned;
use alloc_crate::string::{String, ToString};
use core::borrow::Borrow;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::Deref;

#[repr(transparent)]
pub struct OsStr {
    inner: str,
}

impl OsStr {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> &OsStr {
        // SAFETY: `OsStr` is `#[repr(transparent)]` over `str`.
        unsafe { &*(s as *const str as *const OsStr) }
    }
    pub fn to_str(&self) -> Option<&str> {
        Some(&self.inner)
    }
    pub fn to_string_lossy(&self) -> alloc_crate::borrow::Cow<'_, str> {
        alloc_crate::borrow::Cow::Borrowed(&self.inner)
    }
    pub fn as_str(&self) -> &str {
        &self.inner
    }
    pub fn as_encoded_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
    pub fn len(&self) -> usize {
        self.inner.len()
    }
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
    pub fn to_os_string(&self) -> OsString {
        OsString {
            inner: self.inner.to_string(),
        }
    }
    pub fn as_os_str(&self) -> &OsStr {
        self
    }
}

impl ToOwned for OsStr {
    type Owned = OsString;
    fn to_owned(&self) -> OsString {
        self.to_os_string()
    }
}

impl AsRef<OsStr> for str {
    fn as_ref(&self) -> &OsStr {
        OsStr::from_str(self)
    }
}

impl AsRef<OsStr> for String {
    fn as_ref(&self) -> &OsStr {
        OsStr::from_str(self.as_str())
    }
}

impl AsRef<OsStr> for OsStr {
    fn as_ref(&self) -> &OsStr {
        self
    }
}

impl AsRef<str> for OsStr {
    fn as_ref(&self) -> &str {
        &self.inner
    }
}

impl PartialEq for OsStr {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}
impl Eq for OsStr {}
impl PartialOrd for OsStr {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for OsStr {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.inner.cmp(&other.inner)
    }
}
impl Hash for OsStr {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
    }
}
impl fmt::Debug for OsStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}
impl fmt::Display for OsStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}
impl PartialEq<&str> for OsString {
    fn eq(&self, other: &&str) -> bool {
        self.inner == *other
    }
}
impl PartialEq<str> for OsString {
    fn eq(&self, other: &str) -> bool {
        self.inner == other
    }
}
impl PartialEq<OsString> for str {
    fn eq(&self, other: &OsString) -> bool {
        *self == other.inner
    }
}
impl PartialEq<OsString> for &str {
    fn eq(&self, other: &OsString) -> bool {
        *self == other.inner.as_str()
    }
}
impl PartialEq<str> for OsStr {
    fn eq(&self, other: &str) -> bool {
        self.inner == *other
    }
}

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsString {
    inner: String,
}

impl OsString {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: String::with_capacity(capacity),
        }
    }
    pub fn as_os_str(&self) -> &OsStr {
        OsStr::from_str(&self.inner)
    }
    pub fn as_str(&self) -> &str {
        &self.inner
    }
    pub fn to_str(&self) -> Option<&str> {
        Some(self.inner.as_str())
    }
    pub fn into_string(self) -> Result<String, OsString> {
        Ok(self.inner)
    }
    pub fn push<S: AsRef<OsStr>>(&mut self, s: S) {
        self.inner.push_str(s.as_ref().as_str());
    }
    pub fn clear(&mut self) {
        self.inner.clear();
    }
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }
    pub fn len(&self) -> usize {
        self.inner.len()
    }
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl Deref for OsString {
    type Target = OsStr;
    fn deref(&self) -> &OsStr {
        self.as_os_str()
    }
}

impl AsRef<OsStr> for OsString {
    fn as_ref(&self) -> &OsStr {
        self.as_os_str()
    }
}

impl AsRef<str> for OsString {
    fn as_ref(&self) -> &str {
        &self.inner
    }
}

impl Borrow<OsStr> for OsString {
    fn borrow(&self) -> &OsStr {
        self.as_os_str()
    }
}

impl From<&str> for OsString {
    fn from(s: &str) -> Self {
        Self {
            inner: s.to_string(),
        }
    }
}

impl From<String> for OsString {
    fn from(inner: String) -> Self {
        Self { inner }
    }
}

impl From<&String> for OsString {
    fn from(s: &String) -> Self {
        Self { inner: s.clone() }
    }
}

impl From<&OsStr> for OsString {
    fn from(s: &OsStr) -> Self {
        s.to_os_string()
    }
}

impl fmt::Write for OsString {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.inner.push_str(s);
        Ok(())
    }
}

impl fmt::Debug for OsString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

impl fmt::Display for OsString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

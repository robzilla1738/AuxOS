//! Minimal `std::path` path value types over UTF-8 strings.

use alloc_crate::borrow::ToOwned;
use alloc_crate::string::{String, ToString};
use core::borrow::Borrow;
use core::fmt;
use core::ops::{Add, Deref, Div};

use crate::ffi::{OsStr, OsString};
use crate::io;

#[repr(transparent)]
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Path {
    inner: OsStr,
}

impl Path {
    pub fn new<S: AsRef<OsStr> + ?Sized>(s: &S) -> &Path {
        // SAFETY: `Path` is `#[repr(transparent)]` over `OsStr`.
        unsafe { &*(s.as_ref() as *const OsStr as *const Path) }
    }
    pub fn as_os_str(&self) -> &OsStr {
        &self.inner
    }
    pub fn to_str(&self) -> Option<&str> {
        self.inner.to_str()
    }
    pub fn to_string_lossy(&self) -> alloc_crate::borrow::Cow<'_, str> {
        alloc_crate::borrow::Cow::Owned(self.inner.to_string())
    }
    pub fn display(&self) -> Display<'_> {
        Display { path: self }
    }
    pub fn to_path_buf(&self) -> PathBuf {
        PathBuf {
            inner: self.inner.to_os_string(),
        }
    }
    pub fn is_absolute(&self) -> bool {
        self.inner.as_str().starts_with('/')
    }
    pub fn is_relative(&self) -> bool {
        !self.is_absolute()
    }
    pub fn join<P: AsRef<Path>>(&self, path: P) -> PathBuf {
        let mut buf = self.to_path_buf();
        buf.push(path);
        buf
    }
    pub fn parent(&self) -> Option<&Path> {
        let s = self.inner.as_str();
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() {
            return None;
        }
        let idx = trimmed.rfind('/')?;
        let parent = if idx == 0 { "/" } else { &trimmed[..idx] };
        Some(Path::new(parent))
    }
    pub fn file_name(&self) -> Option<&OsStr> {
        let s = self.inner.as_str().trim_end_matches('/');
        let name = s.rsplit('/').next()?;
        if name.is_empty() || name == "." || name == ".." {
            None
        } else {
            Some(OsStr::from_str(name))
        }
    }
    pub fn file_stem(&self) -> Option<&OsStr> {
        let name = self.file_name()?.to_str()?;
        let stem = match name.rfind('.') {
            Some(0) | None => name,
            Some(idx) => &name[..idx],
        };
        Some(OsStr::from_str(stem))
    }
    pub fn extension(&self) -> Option<&OsStr> {
        let name = self.file_name()?.to_str()?;
        let idx = name.rfind('.')?;
        if idx == 0 || idx + 1 >= name.len() {
            None
        } else {
            Some(OsStr::from_str(&name[idx + 1..]))
        }
    }
    pub fn with_extension<S: AsRef<OsStr>>(&self, extension: S) -> PathBuf {
        let mut buf = self.to_path_buf();
        let _ = buf.set_extension(extension);
        buf
    }
    pub fn with_file_name<S: AsRef<OsStr>>(&self, file_name: S) -> PathBuf {
        let mut buf = self.to_path_buf();
        buf.set_file_name(file_name);
        buf
    }
    pub fn components(&self) -> Components<'_> {
        Components {
            remaining: self.inner.as_str(),
        }
    }
    pub fn iter(&self) -> Components<'_> {
        self.components()
    }
    pub fn starts_with<P: AsRef<Path>>(&self, base: P) -> bool {
        self.inner
            .as_str()
            .starts_with(base.as_ref().inner.as_str())
    }
    pub fn ends_with<P: AsRef<Path>>(&self, child: P) -> bool {
        self.inner.as_str().ends_with(child.as_ref().inner.as_str())
    }
    pub fn exists(&self) -> bool {
        crate::fs::metadata(self).is_ok()
    }
    pub fn is_file(&self) -> bool {
        crate::fs::metadata(self).is_ok()
    }
    pub fn is_dir(&self) -> bool {
        crate::fs::metadata(self)
            .map(|m| m.is_dir())
            .unwrap_or(false)
    }
    pub fn metadata(&self) -> io::Result<crate::fs::Metadata> {
        crate::fs::metadata(self)
    }
    pub fn canonicalize(&self) -> io::Result<PathBuf> {
        crate::fs::canonicalize(self)
    }
    pub fn read_dir(&self) -> io::Result<crate::fs::ReadDir> {
        crate::fs::read_dir(self)
    }
    pub fn symlink_metadata(&self) -> io::Result<crate::fs::Metadata> {
        crate::fs::symlink_metadata(self)
    }
}

// SAFETY: `Path` is a transparent wrapper around `OsStr` (`str`), so the length is
// unambiguous and no precondition can be violated.
unsafe impl Sync for Path {}

impl fmt::Debug for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

impl AsRef<Path> for Path {
    fn as_ref(&self) -> &Path {
        self
    }
}

impl ToOwned for Path {
    type Owned = PathBuf;
    fn to_owned(&self) -> PathBuf {
        self.to_path_buf()
    }
}

impl PartialEq<Path> for PathBuf {
    fn eq(&self, other: &Path) -> bool {
        self.as_path() == other
    }
}

impl PartialEq<PathBuf> for Path {
    fn eq(&self, other: &PathBuf) -> bool {
        self == other.as_path()
    }
}

impl Borrow<Path> for PathBuf {
    fn borrow(&self) -> &Path {
        self.as_path()
    }
}

impl AsRef<OsStr> for Path {
    fn as_ref(&self) -> &OsStr {
        &self.inner
    }
}

impl AsRef<Path> for OsStr {
    fn as_ref(&self) -> &Path {
        Path::new(self)
    }
}

impl AsRef<Path> for OsString {
    fn as_ref(&self) -> &Path {
        Path::new(self.as_os_str())
    }
}

impl AsRef<Path> for str {
    fn as_ref(&self) -> &Path {
        Path::new(self)
    }
}

impl AsRef<Path> for String {
    fn as_ref(&self) -> &Path {
        Path::new(self.as_str())
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.inner.as_str())
    }
}

pub struct Display<'a> {
    path: &'a Path,
}

impl fmt::Display for Display<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.path, f)
    }
}

impl fmt::Debug for Display<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.path, f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component<'a> {
    Prefix(&'a OsStr),
    RootDir,
    CurDir,
    ParentDir,
    Normal(&'a OsStr),
}

pub struct Components<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for Components<'a> {
    type Item = Component<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        while let Some(stripped) = self.remaining.strip_prefix('/') {
            if stripped.len() == self.remaining.len() {
                self.remaining = stripped;
            } else {
                self.remaining = stripped;
                return Some(Component::RootDir);
            }
        }
        if self.remaining.is_empty() {
            return None;
        }
        let end = self.remaining.find('/').unwrap_or(self.remaining.len());
        let segment = &self.remaining[..end];
        self.remaining = &self.remaining[end..];
        match segment {
            "." => Some(Component::CurDir),
            ".." => Some(Component::ParentDir),
            other => Some(Component::Normal(OsStr::from_str(other))),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathBuf {
    inner: OsString,
}

impl PathBuf {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: OsString::with_capacity(capacity),
        }
    }
    pub fn from_path(path: &Path) -> Self {
        path.to_path_buf()
    }
    pub fn as_path(&self) -> &Path {
        Path::new(&self.inner)
    }
    pub fn into_os_string(self) -> OsString {
        self.inner
    }
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }
    pub fn push<P: AsRef<Path>>(&mut self, path: P) {
        let path = path.as_ref();
        let s = path.inner.as_str();
        if self.inner.as_str().is_empty() {
            self.inner.push(s);
            return;
        }
        if s.starts_with('/') {
            self.inner.clear();
            self.inner.push(s);
            return;
        }
        if !self.inner.as_str().ends_with('/') {
            self.inner.push("/");
        }
        self.inner.push(s);
    }
    pub fn pop(&mut self) -> bool {
        let s = self.inner.as_str();
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        match trimmed.rfind('/') {
            Some(0) => {
                self.inner.clear();
                self.inner.push("/");
                true
            }
            Some(idx) => {
                let next = trimmed[..idx].to_string();
                self.inner.clear();
                self.inner.push(&next);
                true
            }
            None => {
                self.inner.clear();
                true
            }
        }
    }
    pub fn set_file_name<S: AsRef<OsStr>>(&mut self, file_name: S) {
        let name = file_name.as_ref().as_str();
        let s = self.inner.as_str().to_string();
        let trimmed = s.trim_end_matches('/');
        let base = match trimmed.rfind('/') {
            Some(idx) => &s[..=idx],
            None => "",
        };
        let next = alloc_crate::format!("{base}{name}");
        self.inner.clear();
        self.inner.push(&next);
    }
    pub fn set_extension<S: AsRef<OsStr>>(&mut self, extension: S) -> bool {
        let ext = extension.as_ref().as_str();
        let current = self.inner.as_str().to_string();
        let (base, _) = match current.rfind('.') {
            Some(idx) if current[..idx].rsplit('/').next().is_some() => {
                (&current[..idx], &current[idx + 1..])
            }
            _ => (current.as_str(), ""),
        };
        let next = if ext.is_empty() {
            base.to_string()
        } else {
            alloc_crate::format!("{base}.{ext}")
        };
        self.inner.clear();
        self.inner.push(&next);
        true
    }
    pub fn extension(&self) -> Option<&OsStr> {
        self.as_path().extension()
    }
    pub fn file_name(&self) -> Option<&OsStr> {
        self.as_path().file_name()
    }
    pub fn parent(&self) -> Option<&Path> {
        self.as_path().parent()
    }
    pub fn to_str(&self) -> Option<&str> {
        self.as_path().to_str()
    }
    pub fn display(&self) -> Display<'_> {
        self.as_path().display()
    }
    pub fn exists(&self) -> bool {
        self.as_path().exists()
    }
    pub fn is_absolute(&self) -> bool {
        self.as_path().is_absolute()
    }
    pub fn join<P: AsRef<Path>>(&self, path: P) -> PathBuf {
        self.as_path().join(path)
    }
}

impl Deref for PathBuf {
    type Target = Path;
    fn deref(&self) -> &Path {
        self.as_path()
    }
}

impl AsRef<Path> for PathBuf {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

impl AsRef<OsStr> for PathBuf {
    fn as_ref(&self) -> &OsStr {
        self.inner.as_os_str()
    }
}

impl From<&Path> for PathBuf {
    fn from(path: &Path) -> Self {
        path.to_path_buf()
    }
}

impl From<&str> for PathBuf {
    fn from(s: &str) -> Self {
        Self {
            inner: OsString::from(s),
        }
    }
}

impl From<String> for PathBuf {
    fn from(s: String) -> Self {
        Self {
            inner: OsString::from(s),
        }
    }
}

impl From<&String> for PathBuf {
    fn from(s: &String) -> Self {
        Self {
            inner: OsString::from(s.as_str()),
        }
    }
}

impl From<OsString> for PathBuf {
    fn from(inner: OsString) -> Self {
        Self { inner }
    }
}

impl From<&OsStr> for PathBuf {
    fn from(s: &OsStr) -> Self {
        Self {
            inner: s.to_os_string(),
        }
    }
}

impl From<&PathBuf> for PathBuf {
    fn from(path: &PathBuf) -> Self {
        path.clone()
    }
}

impl Add<&str> for PathBuf {
    type Output = PathBuf;
    fn add(mut self, rhs: &str) -> PathBuf {
        self.inner.push(rhs);
        self
    }
}

impl Add<&Path> for PathBuf {
    type Output = PathBuf;
    fn add(mut self, rhs: &Path) -> PathBuf {
        self.inner.push(rhs.inner.as_str());
        self
    }
}

impl Div<&str> for PathBuf {
    type Output = PathBuf;
    fn div(self, rhs: &str) -> PathBuf {
        self.join(rhs)
    }
}

impl Extend<OsString> for PathBuf {
    fn extend<T: IntoIterator<Item = OsString>>(&mut self, iter: T) {
        for item in iter {
            self.inner.push(item.as_str());
        }
    }
}

impl fmt::Display for PathBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_path(), f)
    }
}

impl fmt::Debug for PathBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_path(), f)
    }
}

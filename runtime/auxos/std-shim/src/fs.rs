//! Minimal `std::fs` surface: Release 0 PORT has no filesystem service (BLOCK/STORE arrive
//! later), so every filesystem operation returns an explicit `Unsupported`/`NotFound` error.
//! Path values remain constructible so Rune's isolated-font code compiles and never touches a
//! host filesystem.

use alloc_crate::string::String;
use alloc_crate::vec::Vec;

use crate::ffi::OsString;
use crate::io::{self, Error, ErrorKind, Read, Write};
use crate::io::{Seek, SeekFrom};
use crate::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default)]
pub struct File {
    _private: (),
}

impl File {
    pub fn open<P: AsRef<Path>>(path: P) -> io::Result<File> {
        let _ = path.as_ref();
        Err(Error::from(ErrorKind::NotFound))
    }
    pub fn create<P: AsRef<Path>>(path: P) -> io::Result<File> {
        let _ = path.as_ref();
        Err(Error::from(ErrorKind::Unsupported))
    }
    pub fn options() -> OpenOptions {
        OpenOptions::new()
    }
    pub fn metadata(&self) -> io::Result<Metadata> {
        Err(Error::from(ErrorKind::Unsupported))
    }
    pub fn len(&self) -> io::Result<u64> {
        Err(Error::from(ErrorKind::Unsupported))
    }
    pub fn is_empty(&self) -> io::Result<bool> {
        self.len().map(|len| len == 0)
    }
    pub fn sync_all(&self) -> io::Result<()> {
        Err(Error::from(ErrorKind::Unsupported))
    }
    pub fn sync_data(&self) -> io::Result<()> {
        Err(Error::from(ErrorKind::Unsupported))
    }
    pub fn try_clone(&self) -> io::Result<File> {
        Err(Error::from(ErrorKind::Unsupported))
    }
}

impl Read for File {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(Error::from(ErrorKind::Unsupported))
    }
}

impl Write for File {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(Error::from(ErrorKind::Unsupported))
    }
}

impl Read for &File {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(Error::from(ErrorKind::Unsupported))
    }
}

impl Seek for File {
    fn seek(&mut self, _pos: SeekFrom) -> io::Result<u64> {
        Err(Error::from(ErrorKind::Unsupported))
    }
}

impl Seek for &File {
    fn seek(&mut self, _pos: SeekFrom) -> io::Result<u64> {
        Err(Error::from(ErrorKind::Unsupported))
    }
}

#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
}

impl OpenOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn read(mut self, read: bool) -> Self {
        self.read = read;
        self
    }
    pub fn write(mut self, write: bool) -> Self {
        self.write = write;
        self
    }
    pub fn append(mut self, append: bool) -> Self {
        self.append = append;
        self
    }
    pub fn truncate(mut self, truncate: bool) -> Self {
        self.truncate = truncate;
        self
    }
    pub fn create(mut self, create: bool) -> Self {
        self.create = create;
        self
    }
    pub fn create_new(mut self, create_new: bool) -> Self {
        self.create_new = create_new;
        self
    }
    pub fn open<P: AsRef<Path>>(self, path: P) -> io::Result<File> {
        let _ = path.as_ref();
        if self.read
            && !self.write
            && !self.create
            && !self.append
            && !self.truncate
            && !self.create_new
        {
            Err(Error::from(ErrorKind::NotFound))
        } else {
            Err(Error::from(ErrorKind::Unsupported))
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Metadata {
    len: u64,
    is_dir: bool,
    is_file: bool,
}

impl Metadata {
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn is_dir(&self) -> bool {
        self.is_dir
    }
    pub fn is_file(&self) -> bool {
        self.is_file
    }
    pub fn file_type(&self) -> FileType {
        FileType {
            is_dir: self.is_dir,
            is_file: self.is_file,
        }
    }
    pub fn permissions(&self) -> Permissions {
        Permissions
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Permissions;
impl Permissions {
    pub fn readonly(&self) -> bool {
        true
    }
    pub fn set_readonly(&mut self, _readonly: bool) {}
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FileType {
    is_dir: bool,
    is_file: bool,
}
impl FileType {
    pub fn is_dir(&self) -> bool {
        self.is_dir
    }
    pub fn is_file(&self) -> bool {
        self.is_file
    }
    pub fn is_symlink(&self) -> bool {
        false
    }
}

pub struct DirEntry {
    path: PathBuf,
    file_name: OsString,
}

impl DirEntry {
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }
    pub fn file_name(&self) -> OsString {
        self.file_name.clone()
    }
    pub fn metadata(&self) -> io::Result<Metadata> {
        Err(Error::from(ErrorKind::Unsupported))
    }
    pub fn file_type(&self) -> io::Result<FileType> {
        Err(Error::from(ErrorKind::Unsupported))
    }
}

pub struct ReadDir {
    _private: (),
}

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;
    fn next(&mut self) -> Option<Self::Item> {
        None
    }
}

pub fn read_dir<P: AsRef<Path>>(path: P) -> io::Result<ReadDir> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::NotFound))
}

pub fn metadata<P: AsRef<Path>>(path: P) -> io::Result<Metadata> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::NotFound))
}

pub fn symlink_metadata<P: AsRef<Path>>(path: P) -> io::Result<Metadata> {
    metadata(path)
}

pub fn read<P: AsRef<Path>>(path: P) -> io::Result<Vec<u8>> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::NotFound))
}

pub fn read_to_string<P: AsRef<Path>>(path: P) -> io::Result<String> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::NotFound))
}

pub fn write<P: AsRef<Path>, C: AsRef<[u8]>>(path: P, contents: C) -> io::Result<()> {
    let _ = (path.as_ref(), contents.as_ref());
    Err(Error::from(ErrorKind::Unsupported))
}

pub fn create_dir<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::Unsupported))
}

pub fn create_dir_all<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::Unsupported))
}

pub fn remove_file<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::NotFound))
}

pub fn remove_dir<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::NotFound))
}

pub fn remove_dir_all<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::NotFound))
}

pub fn canonicalize<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
    let _ = path.as_ref();
    Err(Error::from(ErrorKind::NotFound))
}

pub fn rename<P: AsRef<Path>, Q: AsRef<Path>>(from: P, to: Q) -> io::Result<()> {
    let _ = (from.as_ref(), to.as_ref());
    Err(Error::from(ErrorKind::Unsupported))
}

pub fn copy<P: AsRef<Path>, Q: AsRef<Path>>(from: P, to: Q) -> io::Result<u64> {
    let _ = (from.as_ref(), to.as_ref());
    Err(Error::from(ErrorKind::Unsupported))
}

pub fn exists<P: AsRef<Path>>(path: P) -> bool {
    metadata(path).is_ok()
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DirBuilder {
    recursive: bool,
}

impl DirBuilder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn recursive(&mut self, recursive: bool) -> &mut Self {
        self.recursive = recursive;
        self
    }
    pub fn create<P: AsRef<Path>>(&self, path: P) -> io::Result<()> {
        let _ = (self.recursive, path.as_ref());
        Err(Error::from(ErrorKind::Unsupported))
    }
}

//! `std::process` compatibility: process id, abort/exit and an inert host-command stub.

use crate::ffi::OsString;
use alloc_crate::vec::Vec;
use core::fmt;

use crate::auxos_sys;
use crate::ffi::OsStr;
use crate::io;

pub fn id() -> u32 {
    1
}

pub fn abort() -> ! {
    auxos_sys::exit(101);
}

pub fn exit(code: i32) -> ! {
    auxos_sys::exit(code as u64);
}

pub struct ExitStatus {
    code: Option<i32>,
}

impl ExitStatus {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
    pub fn code(&self) -> Option<i32> {
        self.code
    }
}

impl fmt::Debug for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExitStatus")
            .field("code", &self.code)
            .finish()
    }
}

pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output")
            .field("status", &self.status)
            .finish()
    }
}

pub struct Command {
    program: OsString,
    args: Vec<OsString>,
}

impl Command {
    pub fn new<S: AsRef<OsStr>>(program: S) -> Self {
        Self {
            program: program.as_ref().to_os_string(),
            args: Vec::new(),
        }
    }
    pub fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        for arg in args {
            self.args.push(arg.as_ref().to_os_string());
        }
        self
    }
    pub fn env<K: AsRef<OsStr>, V: AsRef<OsStr>>(&mut self, _key: K, _value: V) -> &mut Self {
        self
    }
    pub fn output(&mut self) -> io::Result<Output> {
        let _ = (&self.program, &self.args);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    pub fn status(&mut self) -> io::Result<ExitStatus> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    pub fn spawn(&mut self) -> io::Result<Child> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

pub struct Child {
    pub id: u32,
}

impl Child {
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    pub fn kill(&mut self) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Command")
            .field("program", &self.program)
            .field("args", &self.args)
            .finish()
    }
}

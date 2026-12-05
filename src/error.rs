use std::fmt;

/// Result alias for `rpf9` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned while parsing, decompressing, or inspecting an RPF9 archive.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    InvalidHeader { at: usize, reason: &'static str },
    InvalidLayout { reason: &'static str },
    Zlib { at: usize, message: String },
    Pso { at: usize, message: String },
    NotFound(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::InvalidHeader { at, reason } => {
                write!(f, "invalid RPF9 header at 0x{at:x}: {reason}")
            }
            Error::InvalidLayout { reason } => write!(f, "invalid RPF9 layout: {reason}"),
            Error::Zlib { at, message } => write!(f, "zlib error at 0x{at:x}: {message}"),
            Error::Pso { at, message } => write!(f, "PSO error at 0x{at:x}: {message}"),
            Error::NotFound(msg) => write!(f, "not found: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

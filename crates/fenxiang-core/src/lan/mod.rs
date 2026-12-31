//! Port of Fenxiang.Core.Lan.

pub mod coap_discovery_codec;
pub mod discovery_service;
pub mod softbus_frame_codec;
pub mod subnet_enumerator;

use std::fmt;

/// Error hierarchy mirroring the exceptions thrown by the C# LAN helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanError {
    Argument(String),
    ArgumentOutOfRange(String),
    InvalidData(String),
    EndOfStream(String),
    ObjectDisposed(String),
    Io(String),
    Socket(String),
}

impl LanError {
    pub fn argument(message: impl AsRef<str>, param_name: &str) -> Self {
        LanError::Argument(format!("{} (Parameter '{}')", message.as_ref(), param_name))
    }

    pub fn argument_plain(message: impl Into<String>) -> Self {
        LanError::Argument(message.into())
    }

    pub fn argument_out_of_range(
        message: impl AsRef<str>,
        param_name: &str,
        actual: impl fmt::Display,
    ) -> Self {
        LanError::ArgumentOutOfRange(format!(
            "{} (Parameter '{}')\nActual value was {}.",
            message.as_ref(),
            param_name,
            actual
        ))
    }

    pub fn invalid_data(message: impl Into<String>) -> Self {
        LanError::InvalidData(message.into())
    }

    pub fn end_of_stream(message: impl Into<String>) -> Self {
        LanError::EndOfStream(message.into())
    }

    pub fn object_disposed(message: impl Into<String>) -> Self {
        LanError::ObjectDisposed(message.into())
    }

    pub fn io(message: impl Into<String>) -> Self {
        LanError::Io(message.into())
    }

    pub fn socket(message: impl Into<String>) -> Self {
        LanError::Socket(message.into())
    }
}

impl fmt::Display for LanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LanError::Argument(m)
            | LanError::ArgumentOutOfRange(m)
            | LanError::InvalidData(m)
            | LanError::EndOfStream(m)
            | LanError::ObjectDisposed(m)
            | LanError::Io(m)
            | LanError::Socket(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for LanError {}

impl From<std::io::Error> for LanError {
    fn from(e: std::io::Error) -> Self {
        LanError::Io(e.to_string())
    }
}

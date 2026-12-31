//! Port of Fenxiang.Core.Protocol.

pub mod ble_adv;
pub mod ccmp;
pub mod control_crypto;
pub mod dfile;
pub mod dtcp;
pub mod handshake;
pub mod p2p_codec;
pub mod rsa_codec;
pub mod socket_exchange;

use std::fmt;

/// Error hierarchy mirroring the C# protocol exceptions.
///
/// In C# `CcmpException` (and its subclasses `CcmpIncompleteFrameException`
/// and `UnsupportedControlExchangeException`) derives from `ArgumentException`;
/// the variants below preserve the concrete exception type so callers can
/// distinguish them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Ccmp(String),
    Incomplete(String),
    Unsupported(String),
    Argument(String),
    Crypto(String),
}

impl ProtocolError {
    pub fn ccmp(message: impl Into<String>) -> Self {
        ProtocolError::Ccmp(message.into())
    }

    pub fn incomplete(message: impl Into<String>) -> Self {
        ProtocolError::Incomplete(message.into())
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        ProtocolError::Unsupported(message.into())
    }

    /// `new ArgumentException(message, paramName)` — .NET appends the
    /// parameter name to `Message`.
    pub fn argument(message: impl AsRef<str>, param_name: &str) -> Self {
        ProtocolError::Argument(format!("{} (Parameter '{}')", message.as_ref(), param_name))
    }

    /// `new ArgumentException(message)` without a parameter name.
    pub fn argument_plain(message: impl Into<String>) -> Self {
        ProtocolError::Argument(message.into())
    }

    pub fn crypto(message: impl Into<String>) -> Self {
        ProtocolError::Crypto(message.into())
    }

    pub fn message(&self) -> &str {
        match self {
            ProtocolError::Ccmp(m)
            | ProtocolError::Incomplete(m)
            | ProtocolError::Unsupported(m)
            | ProtocolError::Argument(m)
            | ProtocolError::Crypto(m) => m,
        }
    }

    /// Equivalent of `ex.GetType().Name` in C#.
    pub fn type_name(&self) -> &'static str {
        match self {
            ProtocolError::Ccmp(_) => "CcmpException",
            ProtocolError::Incomplete(_) => "CcmpIncompleteFrameException",
            ProtocolError::Unsupported(_) => "UnsupportedControlExchangeException",
            ProtocolError::Argument(_) => "ArgumentException",
            ProtocolError::Crypto(_) => "CryptographicException",
        }
    }

    /// True when the C# exception would be catchable as `ArgumentException`
    /// (which includes CcmpException and its subclasses).
    pub fn is_argument_exception(&self) -> bool {
        matches!(
            self,
            ProtocolError::Ccmp(_)
                | ProtocolError::Incomplete(_)
                | ProtocolError::Unsupported(_)
                | ProtocolError::Argument(_)
        )
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ProtocolError {}

pub type ProtocolResult<T> = Result<T, ProtocolError>;

pub(crate) fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

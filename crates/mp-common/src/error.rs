use thiserror::Error;

#[derive(Debug, Error)]
pub enum MpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("config error: {0}")]
    Config(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("invalid address: {0}")]
    InvalidAddress(String),

    #[error("invalid UUID: {0}")]
    InvalidUuid(String),

    #[error("routing error: {0}")]
    Routing(String),

    #[error("DNS error: {0}")]
    Dns(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("connection closed")]
    Closed,

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("{0}")]
    Other(String),
}

impl From<anyhow::Error> for MpError {
    fn from(err: anyhow::Error) -> Self {
        MpError::Other(err.to_string())
    }
}

pub type Result<T> = std::result::Result<T, MpError>;

use serde_json::{json, Value};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReaError {
    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("binary format error: {0}")]
    BinaryFormat(String),

    #[error("security violation: {0}")]
    SecurityViolation(String),

    #[error("ghidra unavailable: {0}")]
    GhidraUnavailable(String),

    #[error("ghidra failed: {0}")]
    GhidraFailed(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl ReaError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "not_found",
            Self::InvalidInput(_) => "invalid_input",
            Self::BinaryFormat(_) => "binary_format_error",
            Self::SecurityViolation(_) => "security_violation",
            Self::GhidraUnavailable(_) => "ghidra_unavailable",
            Self::GhidraFailed(_) => "ghidra_failed",
            Self::Timeout(_) => "timeout",
            Self::SessionNotFound(_) => "session_not_found",
            Self::Internal(_) => "internal_error",
        }
    }

    pub fn category(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "not_found",
            Self::InvalidInput(_) => "invalid_input",
            Self::BinaryFormat(_) => "unsupported_format",
            Self::SecurityViolation(_) => "permission_denied",
            Self::GhidraUnavailable(_) => "unavailable",
            Self::GhidraFailed(_) => "execution_failed",
            Self::Timeout(_) => "timeout",
            Self::SessionNotFound(_) => "session_not_found",
            Self::Internal(_) => "internal",
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::GhidraFailed(_) | Self::Timeout(_) | Self::SessionNotFound(_)
        )
    }

    pub fn to_mcp_error_value(&self) -> Value {
        json!({
            "error": {
                "code": self.code(),
                "category": self.category(),
                "message": self.to_string(),
                "retryable": self.is_retryable(),
            }
        })
    }
}

impl From<std::io::Error> for ReaError {
    fn from(err: std::io::Error) -> Self {
        Self::Internal(err.to_string())
    }
}

impl From<serde_json::Error> for ReaError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidInput(err.to_string())
    }
}

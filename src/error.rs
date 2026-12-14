use http::StatusCode;

#[derive(Debug, thiserror::Error)]
pub enum QrError {
    #[error("invalid name: {0}")]
    InvalidName(String),
    #[error("invalid host: {0}")]
    InvalidHost(String),
    #[error("unknown site: {0}")]
    UnknownSite(String),
    #[error("unknown version: {site}@{version}")]
    UnknownVersion { site: String, version: String },
    #[error("version already exists: {site}@{version}")]
    VersionExists { site: String, version: String },
    #[error("host conflict: {0}")]
    HostConflict(String),
    #[error("no previous release: {0}")]
    NoPreviousRelease(String),
    #[error("hash mismatch: {0}")]
    HashMismatch(String),
    #[error("integrity mismatch: {0}")]
    IntegrityMismatch(String),
    #[error("upstream must be 127.0.0.1 literal: {0}")]
    UpstreamNotLoopback(String),
    #[error("concurrent operation in progress")]
    Conflict,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl QrError {
    pub fn status(&self) -> StatusCode {
        match self {
            QrError::InvalidName(_) | QrError::InvalidHost(_) => StatusCode::BAD_REQUEST,
            QrError::UnknownSite(_) | QrError::UnknownVersion { .. } => StatusCode::NOT_FOUND,
            QrError::VersionExists { .. }
            | QrError::HostConflict(_)
            | QrError::NoPreviousRelease(_)
            | QrError::Conflict => StatusCode::CONFLICT,
            QrError::HashMismatch(_)
            | QrError::IntegrityMismatch(_)
            | QrError::UpstreamNotLoopback(_) => StatusCode::UNPROCESSABLE_ENTITY,
            QrError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            QrError::InvalidName(_) => "invalid_name",
            QrError::InvalidHost(_) => "invalid_host",
            QrError::UnknownSite(_) => "unknown_site",
            QrError::UnknownVersion { .. } => "unknown_version",
            QrError::VersionExists { .. } => "version_exists",
            QrError::HostConflict(_) => "host_conflict",
            QrError::NoPreviousRelease(_) => "no_previous",
            QrError::HashMismatch(_) => "hash_mismatch",
            QrError::IntegrityMismatch(_) => "integrity_mismatch",
            QrError::UpstreamNotLoopback(_) => "upstream_not_loopback",
            QrError::Conflict => "conflict",
            QrError::Io(_) => "internal",
        }
    }
}

pub type QrResult<T> = Result<T, QrError>;

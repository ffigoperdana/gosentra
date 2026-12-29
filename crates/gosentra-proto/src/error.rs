use thiserror::Error;

/// Errors produced while handling protocol data.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("unsupported encryption method")]
    UnsupportedEncryption,
    #[error("decryption failed")]
    Decrypt,
    #[error("decompression failed")]
    Inflate,
    #[error("checksum mismatch")]
    ChecksumMismatch,
    #[error("message too large")]
    TooLarge,
    #[error("malformed message: {0}")]
    Malformed(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_are_stable() {
        assert_eq!(
            ProtoError::Malformed("x").to_string(),
            "malformed message: x"
        );
    }
}

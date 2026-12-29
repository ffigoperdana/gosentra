//! Wazuh 4.14 agent protocol: pure data handling, no I/O.

pub mod enroll;
pub mod error;
pub mod keys;

pub use error::ProtoError;

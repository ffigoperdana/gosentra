//! Wazuh 4.14 agent protocol: pure data handling, no I/O.

pub mod enroll;
pub mod error;
pub mod frame;
pub mod keys;
pub mod secure;

pub use error::ProtoError;

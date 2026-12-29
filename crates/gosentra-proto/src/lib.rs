//! Wazuh 4.14 agent protocol: pure data handling, no I/O.

pub mod ar;
pub mod control;
pub mod enroll;
pub mod error;
pub mod event;
pub mod frame;
pub mod keys;
pub mod replay;
pub mod rsync;
pub mod secure;

pub use error::ProtoError;

use std::io;

use thiserror::Error;

/// Why a store operation failed. Messages never contain keys or tokens.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sql(#[from] sqlx::Error),
    #[error("database migration failed: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("database file error: {0}")]
    Io(#[from] io::Error),
    #[error("the master key must be exactly 64 hex characters")]
    InvalidMasterKey,
    #[error("the master key does not belong to this database")]
    WrongMasterKey,
    #[error("no agent with this id")]
    UnknownAgent,
    #[error("invalid agent name")]
    InvalidAgentName,
    #[error("the token lifetime is out of range")]
    InvalidTokenLifetime,
    #[error("corrupt database: {0}")]
    Corrupt(String),
}

//! Offline computation of Ethereum function selectors.

pub mod keccak;

pub use keccak::keccak256;

/// Crate version, taken from the package manifest at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

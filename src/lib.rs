//! Offline computation of Ethereum function selectors.
//!
//! The crate bundles a small Keccak-256 implementation so selector lookups
//! work without network access or third-party crates.

pub mod keccak;
pub mod selector;

pub use keccak::keccak256;
pub use selector::{canonicalize, selector, selector_hex, SelectorError};

/// Crate version, taken from the package manifest at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

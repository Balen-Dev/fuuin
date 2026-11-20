/// Returns the crate version as declared in `Cargo.toml`.
pub fn fuuin_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Streaming SHA-256 of files.
pub mod hash;

/// Returns the crate version as declared in `Cargo.toml`.
pub fn fuuin_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub mod check;
pub mod cli;
/// Streaming SHA-256 of files.
pub mod hash;
pub mod ui;
pub mod virustotal;

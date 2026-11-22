/// Returns the crate version as declared in `Cargo.toml`.
pub fn fuuin_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub mod check;
pub mod cli;
pub mod clock;
pub mod distro;
pub mod doctor;
pub mod guided;
/// Streaming SHA-256 of files.
pub mod hash;
pub mod home;
/// Plausible guest user names and hostnames.
pub mod persona;
/// The scored session report built from an evidence folder.
pub mod report;
pub mod sandbox;
pub mod ui;
pub mod virustotal;

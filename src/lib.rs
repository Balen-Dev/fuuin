/// Returns the crate version as declared in `Cargo.toml`.
pub fn fuuin_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

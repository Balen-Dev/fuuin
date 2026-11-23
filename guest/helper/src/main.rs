//! `sysmond`: guest-side helper. The daemon arrives in later tasks.

// Wired into the daemon by later tasks; until then nothing calls them.
#[allow(dead_code)]
mod clock;
#[allow(dead_code)]
mod proto;
#[allow(dead_code)]
mod queue;
#[allow(dead_code)]
mod sender;

fn main() {
    // No daemon yet: `--flush` is recognized and does nothing.
    let _flush = std::env::args().any(|a| a == "--flush");
    std::process::exit(0);
}

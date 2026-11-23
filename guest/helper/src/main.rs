//! `sysmond`: guest-side helper. The daemon arrives in later tasks.

// Wired into the daemon by later tasks; until then nothing calls them.
#[allow(dead_code)]
mod clock;
// `serve` is wired in by the daemon task; `flush` is already used.
#[allow(dead_code)]
mod control;
#[allow(dead_code)]
mod proto;
#[allow(dead_code)]
mod queue;
#[allow(dead_code)]
mod sample;
#[allow(dead_code)]
mod sender;
#[allow(dead_code)]
mod tree;

fn main() {
    if std::env::args().any(|a| a == "--flush") {
        std::process::exit(control::flush());
    }
    // The daemon proper arrives in a later task.
    std::process::exit(0);
}

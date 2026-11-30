//! `sysmond`: guest-side helper. With no arguments it runs the daemon;
//! `--flush` is the shutdown handshake client.

// Off Linux only the portable modules build (for their tests), so the daemon
// does not use them.
#[cfg(target_os = "linux")]
mod audit;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod clock;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod control;
#[cfg(target_os = "linux")]
mod daemon;
#[cfg(target_os = "linux")]
mod files;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod key;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod ksyms;
#[cfg(target_os = "linux")]
mod nl;
#[cfg(target_os = "linux")]
mod procs;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod ready;
// The file, sys and ksym lines arrive in later tasks.
#[allow(dead_code)]
mod proto;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod queue;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod sample;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod sender;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod tree;

fn main() {
    // Never print to the console: the default hook writes panic messages to
    // stderr, which may be the guest console.
    std::panic::set_hook(Box::new(|_| {}));
    if std::env::args().any(|a| a == "--flush") {
        std::process::exit(control::flush());
    }
    #[cfg(target_os = "linux")]
    std::process::exit(daemon::run());
    // The daemon needs Linux (netlink connector, vsock).
    #[cfg(not(target_os = "linux"))]
    std::process::exit(1);
}

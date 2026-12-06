//! Guest networking: a tap device per session, always.
//!
//! The guest always gets `eth0` with an address, a gateway and a DNS server,
//! so it never looks disconnected. With `--net` the host forwards and
//! masquerades the tap's /30 out of its default interface. With `--no-net`
//! the host drops everything arriving on the tap (forwarded or addressed to
//! the host itself), so the guest's connections simply time out.

use super::firecracker::{JAIL_GID, JAIL_UID};
use super::session::run_quiet;
use crate::cli::NetChoice;
use crate::persona::random_u64;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Guest-side network parameters, handed to the guest's init on the kernel
/// command line (`net.addr=`, `net.gw=`, `net.dns=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestNet {
    /// Guest address with prefix, `172.16.<x>.2/30`.
    pub addr: String,
    /// Default gateway, the host side of the tap, `172.16.<x>.1`.
    pub gw: String,
    /// Nameserver the guest is told to use.
    pub dns: String,
}

/// OUIs of common NIC and server vendors, checked against the IEEE registry
/// (`/usr/share/ieee-data/oui.txt`). All are globally administered unicast
/// prefixes.
pub(crate) const VENDOR_OUIS: &[[u8; 3]] = &[
    [0x00, 0x1b, 0x21], // Intel Corporate
    [0x3c, 0xfd, 0xfe], // Intel Corporate
    [0xa4, 0xbf, 0x01], // Intel Corporate
    [0x00, 0x15, 0x17], // Intel Corporate
    [0x00, 0xe0, 0x4c], // Realtek Semiconductor
    [0x00, 0x14, 0x22], // Dell
    [0xf8, 0xbc, 0x12], // Dell
    [0x18, 0x66, 0xda], // Dell
    [0x00, 0x17, 0xa4], // Hewlett Packard
    [0x3c, 0xd9, 0x2b], // Hewlett Packard
    [0x00, 0x25, 0x90], // Super Micro Computer
    [0xac, 0x1f, 0x6b], // Super Micro Computer
    [0x00, 0x1a, 0x92], // ASUSTek
    [0x2c, 0x56, 0xdc], // ASUSTek
    [0x00, 0x24, 0x1d], // Gigabyte
    [0x1c, 0x1b, 0x0d], // Gigabyte
    [0x10, 0xc5, 0x95], // Lenovo
    [0xa4, 0x11, 0x94], // Lenovo
];

/// A MAC with a real vendor OUI and random lower bytes, `aa:bb:cc:dd:ee:ff`.
pub(crate) fn random_mac() -> String {
    let r = random_u64();
    let oui = VENDOR_OUIS[(r % VENDOR_OUIS.len() as u64) as usize];
    let low = (r >> 32).to_be_bytes();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        oui[0], oui[1], oui[2], low[5], low[6], low[7]
    )
}

/// Tap device name for a session: `fc-<first 6 hex of the session id>`.
pub(crate) fn tap_name(session_id: &str) -> String {
    let tag: String = session_id.chars().take(6).collect();
    format!("fc-{tag}")
}

/// Third octet of the session's `172.16.<x>.0/30`, derived from its id;
/// always in `1..=254`.
pub(crate) fn subnet_octet(session_id: &str) -> u8 {
    // FNV-1a over the id, folded into 1..=254.
    let mut h: u32 = 0x811c_9dc5;
    for b in session_id.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    (h % 254) as u8 + 1
}

/// [`subnet_octet`], moved on to the next free value if `used` has it.
pub(crate) fn pick_octet(session_id: &str, used: &[u8]) -> Option<u8> {
    let start = subnet_octet(session_id);
    (0..254u16)
        .map(|i| ((u16::from(start) - 1 + i) % 254 + 1) as u8)
        .find(|x| !used.contains(x))
}

/// Third octets of every `172.16.<x>.<y>` address in `ip -o -4 addr` output.
pub(crate) fn used_octets(ip_addr: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for line in ip_addr.lines() {
        let mut words = line.split_whitespace();
        while let Some(w) = words.next() {
            if w != "inet" {
                continue;
            }
            let Some(addr) = words.next() else { break };
            let ip = addr.split('/').next().unwrap_or("");
            let parts: Vec<&str> = ip.split('.').collect();
            if parts.len() == 4
                && parts[0] == "172"
                && parts[1] == "16"
                && let Ok(x) = parts[2].parse::<u8>()
                && !v.contains(&x)
            {
                v.push(x);
            }
        }
    }
    v
}

/// Interface of the first default route in `ip -o route show default`.
pub(crate) fn parse_default_iface(routes: &str) -> Option<String> {
    routes.lines().find_map(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.first() != Some(&"default") {
            return None;
        }
        let i = w.iter().position(|x| *x == "dev")?;
        w.get(i + 1).map(|s| s.to_string())
    })
}

/// First IPv4 nameserver in resolv.conf text that is not loopback and not
/// one of the host's own addresses (`local`). A local one (WSL2's DNS
/// tunnel at 10.255.255.254 on `lo`, a dnsmasq bound to a LAN address) is
/// behind the raw table's drop of host-local destinations, so the guest
/// would get no answers from it.
pub(crate) fn parse_nameserver(resolv: &str, local: &[String]) -> Option<String> {
    resolv.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        if w.next() != Some("nameserver") {
            return None;
        }
        let ip: std::net::Ipv4Addr = w.next()?.parse().ok()?;
        let s = ip.to_string();
        (!ip.is_loopback() && !ip.is_unspecified() && !local.contains(&s)).then_some(s)
    })
}

/// Every IPv4 address in `ip -o -4 addr` output, without its prefix.
pub(crate) fn local_ipv4s(ip_addr: &str) -> Vec<String> {
    let mut v = Vec::new();
    for line in ip_addr.lines() {
        let mut words = line.split_whitespace();
        while let Some(w) = words.next() {
            if w == "inet"
                && let Some(a) = words.next()
                && let Ok(ip) = a
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .parse::<std::net::Ipv4Addr>()
            {
                v.push(ip.to_string());
            }
        }
    }
    v
}

/// Guest parameters for subnet `172.16.<octet>.0/30`. With `On` the guest
/// gets the host's upstream nameserver (1.1.1.1 if none); with `Off` the
/// gateway itself, so the guest still looks fully configured.
pub(crate) fn guest_net(octet: u8, choice: NetChoice, host_dns: Option<&str>) -> GuestNet {
    let gw = format!("172.16.{octet}.1");
    let dns = match choice {
        NetChoice::On => host_dns.unwrap_or("1.1.1.1").to_string(),
        NetChoice::Off => gw.clone(),
    };
    GuestNet {
        addr: format!("172.16.{octet}.2/30"),
        gw,
        dns,
    }
}

pub(crate) fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// Destinations a `--net` guest may not forward to: private, link-local,
/// CGNAT and loopback ranges (the Lima VM's neighbours, the analyst's Mac
/// behind the Lima gateway, the LAN, other sessions), plus the rest of the
/// IANA special-purpose IPv4 space. 198.18.0.0/15 is where fake-IP proxies
/// (Clash, Surge, sing-box) map internal names on the analyst's machine, so
/// leaving it open would route around the private-range blocks. The
/// session's DNS server is still reached through its own ACCEPT above these.
pub(crate) const BLOCKED_RANGES: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "0.0.0.0/8",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// The guest's own address in `subnet` (`172.16.<x>.0/30` -> `172.16.<x>.2`),
/// the only source a session's tap may forward from.
pub(crate) fn guest_ip(subnet: &str) -> Option<String> {
    let base: std::net::Ipv4Addr = subnet.strip_suffix("/30")?.parse().ok()?;
    let n = u32::from(base);
    (n & 0b11 == 0).then(|| std::net::Ipv4Addr::from(n + 2).to_string())
}

/// Firewall commands (full argv), in the order they are applied, that set
/// up `choice` for `tap`. Rules are inserted with `-I` (top of the chain)
/// so nothing earlier in the chain overrides them; each insert lands above
/// the previous one, so the resulting chain order is the reverse of this
/// list, and the catch-all DROPs are added before the ACCEPTs they back up.
///
/// The raw table's PREROUTING runs before conntrack, NAT and the filter
/// table, and Docker only adds its own rules there, so the raw DROPs keep
/// isolating the tap even if a dockerd restart re-inserts its jumps above
/// the filter rules (its DNAT to published ports happens in nat PREROUTING,
/// after raw). The filter rules stay as a second layer. A flush removes
/// both layers at once: `firewall-cmd --reload` with firewalld's iptables
/// backend flushes every built-in table, raw included, and so does a manual
/// `iptables -F` or `iptables -t raw -F`. [`while_isolated`] checks the
/// rules during the session and stops the VM when one is gone.
///
/// `Off`: every packet from the tap is dropped in raw, and FORWARD both ways
/// and INPUT are dropped in filter, for IPv4 and IPv6.
///
/// `On`, resulting raw PREROUTING order for the tap: DROP any source other
/// than `guest`, DROP anything for a host-local address (the INPUT DROP,
/// and also Docker's DNAT to published ports, which matches local
/// destinations), ACCEPT DNS to `dns`, DROP each of [`BLOCKED_RANGES`].
/// Resulting FORWARD order: DROP any source other than `guest` (no spoofed
/// packets out the uplink, no riding another session's MASQUERADE), DNS to
/// `dns` (udp, tcp), DROP to each of [`BLOCKED_RANGES`], ACCEPT `guest` out
/// of `iface`, ACCEPT replies back in, DROP anything else toward the tap (no
/// new connection into the guest) and anything else from it. The host
/// itself is unreachable (INPUT DROP). `iface` and `dns` are only used by
/// `On`. POSTROUTING cannot match an input interface, so the MASQUERADE rule
/// is scoped by source subnet; the source pinning above it keeps other
/// sessions' addresses from reaching it through this tap.
pub(crate) fn rules_for(
    choice: NetChoice,
    tap: &str,
    subnet: &str,
    iface: &str,
    dns: &str,
) -> Vec<Vec<String>> {
    let w = "-w";
    match choice {
        NetChoice::On => {
            // The subnet is always one the runner made; an unparsable one
            // pins to an address no packet carries, so the tap forwards
            // nothing rather than everything.
            let guest = guest_ip(subnet).unwrap_or_else(|| "255.255.255.255".to_string());
            let guest = guest.as_str();
            let raw = |rest: &[&str]| {
                let mut a = argv(&["iptables", w, "-t", "raw", "-I", "PREROUTING", "-i", tap]);
                a.extend(argv(rest));
                a
            };
            let mut v = Vec::new();
            for range in BLOCKED_RANGES.iter().rev() {
                v.push(raw(&["-d", range, "-j", "DROP"]));
            }
            for proto in ["tcp", "udp"] {
                v.push(raw(&[
                    "-s", guest, "-d", dns, "-p", proto, "--dport", "53", "-j", "ACCEPT",
                ]));
            }
            v.push(raw(&[
                "-m",
                "addrtype",
                "--dst-type",
                "LOCAL",
                "-j",
                "DROP",
            ]));
            v.push(raw(&["!", "-s", guest, "-j", "DROP"]));
            v.extend([
                argv(&["iptables", w, "-I", "INPUT", "-i", tap, "-j", "DROP"]),
                argv(&["iptables", w, "-I", "FORWARD", "-i", tap, "-j", "DROP"]),
                argv(&["iptables", w, "-I", "FORWARD", "-o", tap, "-j", "DROP"]),
                argv(&[
                    "iptables",
                    w,
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-s",
                    subnet,
                    "-o",
                    iface,
                    "-j",
                    "MASQUERADE",
                ]),
                argv(&[
                    "iptables",
                    w,
                    "-I",
                    "FORWARD",
                    "-i",
                    iface,
                    "-o",
                    tap,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ]),
                argv(&[
                    "iptables", w, "-I", "FORWARD", "-i", tap, "-s", guest, "-o", iface, "-j",
                    "ACCEPT",
                ]),
            ]);
            for range in BLOCKED_RANGES.iter().rev() {
                v.push(argv(&[
                    "iptables", w, "-I", "FORWARD", "-i", tap, "-d", range, "-j", "DROP",
                ]));
            }
            for proto in ["tcp", "udp"] {
                v.push(argv(&[
                    "iptables", w, "-I", "FORWARD", "-i", tap, "-s", guest, "-d", dns, "-p", proto,
                    "--dport", "53", "-j", "ACCEPT",
                ]));
            }
            v.push(argv(&[
                "iptables", w, "-I", "FORWARD", "-i", tap, "!", "-s", guest, "-j", "DROP",
            ]));
            v
        }
        NetChoice::Off => ["iptables", "ip6tables"]
            .iter()
            .flat_map(|tool| {
                [
                    argv(&[
                        tool,
                        w,
                        "-t",
                        "raw",
                        "-I",
                        "PREROUTING",
                        "-i",
                        tap,
                        "-j",
                        "DROP",
                    ]),
                    argv(&[tool, w, "-I", "FORWARD", "-i", tap, "-j", "DROP"]),
                    argv(&[tool, w, "-I", "FORWARD", "-o", tap, "-j", "DROP"]),
                    argv(&[tool, w, "-I", "INPUT", "-i", tap, "-j", "DROP"]),
                ]
            })
            .collect(),
    }
}

fn to_delete(rule: &[String]) -> Vec<String> {
    rule.iter()
        .map(|a| match a.as_str() {
            "-A" | "-I" => "-D".to_string(),
            _ => a.clone(),
        })
        .collect()
}

/// The `iptables -C` form of a rule's add or delete command: it exits 0
/// only while that exact rule is in its chain.
pub(crate) fn to_check(rule: &[String]) -> Vec<String> {
    rule.iter()
        .map(|a| match a.as_str() {
            "-A" | "-I" | "-D" => "-C".to_string(),
            _ => a.clone(),
        })
        .collect()
}

/// The commands that remove [`rules_for`]'s rules, in reverse order.
pub(crate) fn rules_cleanup_for(
    choice: NetChoice,
    tap: &str,
    subnet: &str,
    iface: &str,
    dns: &str,
) -> Vec<Vec<String>> {
    rules_for(choice, tap, subnet, iface, dns)
        .iter()
        .rev()
        .map(|r| to_delete(r))
        .collect()
}

const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
/// Shared record of `ip_forward`'s value before any session changed it.
/// Root-only (`/run/fuuin` is 0700), mode 0600.
pub(crate) const FORWARD_MARKER: &str = "/run/fuuin/ip_forward.orig";

/// What a session does to `ip_forward` at setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardSetup {
    /// Already on, or not needed (`Off`).
    Leave,
    /// Turn it on; first record the original value (0) in the marker if no
    /// marker exists yet.
    Enable { write_marker: bool },
}

/// Setup decision: `On` needs forwarding; the first session to change the
/// value records the original in the shared marker.
pub(crate) fn forward_setup_action(
    choice: NetChoice,
    currently_on: bool,
    marker_present: bool,
) -> ForwardSetup {
    match (choice, currently_on) {
        (NetChoice::On, false) => ForwardSetup::Enable {
            write_marker: !marker_present,
        },
        _ => ForwardSetup::Leave,
    }
}

/// What a session does to `ip_forward` once its own tap is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardTeardown {
    /// Other sessions still exist, or nobody changed it.
    Keep,
    /// Write the marker's value back and delete the marker.
    RestoreFromMarker,
    /// The marker is gone but this session turned forwarding on from 0.
    RestoreOff,
}

/// Teardown decision. Whichever session ends last (no other `fc-*` tap)
/// restores the recorded original, whether or not it changed the value
/// itself, so overlapping sessions cannot leave forwarding on.
pub(crate) fn forward_teardown_action(
    marker_present: bool,
    other_taps: bool,
    changed_by_me: bool,
) -> ForwardTeardown {
    if other_taps {
        ForwardTeardown::Keep
    } else if marker_present {
        ForwardTeardown::RestoreFromMarker
    } else if changed_by_me {
        ForwardTeardown::RestoreOff
    } else {
        ForwardTeardown::Keep
    }
}

/// Runs a host networking command with an empty environment.
pub(crate) fn host(argv: &[String]) -> io::Result<()> {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    run_quiet(&mut cmd, &argv.join(" "))
}

pub(crate) fn host_out(argv: &[&str]) -> io::Result<String> {
    let out = Command::new(argv[0])
        .args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "{} failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The host's upstream nameserver: the first non-loopback one in
/// `/etc/resolv.conf`, else in systemd-resolved's upstream list.
fn host_nameserver() -> Option<String> {
    let local = local_ipv4s(&host_out(&["ip", "-o", "-4", "addr", "show"]).unwrap_or_default());
    ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"]
        .iter()
        .find_map(|p| parse_nameserver(&fs::read_to_string(p).ok()?, &local))
}

/// Whether `iptables -C` says the rule is gone: exit status 1 is "no such
/// rule"; anything else (it is there, or the check itself failed) is not.
fn rule_absent(rule: &[String]) -> bool {
    let check = to_check(rule);
    Command::new(&check[0])
        .args(&check[1..])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .is_ok_and(|o| o.status.code() == Some(1))
}

/// How often [`while_isolated`] checks the session's firewall rules.
pub(crate) const RULE_CHECK_EVERY: Duration = Duration::from_secs(3);

/// Runs `check` every `every` until `done` is set. The first time it
/// reports missing rules, it sets `stop` (the console bridge and the wait
/// loop then end the session, which stops the VM) and returns them.
pub(crate) fn watch_rules(
    check: impl Fn() -> Vec<String>,
    done: &AtomicBool,
    stop: &AtomicBool,
    every: Duration,
) -> Option<Vec<String>> {
    let slice = Duration::from_millis(50).min(every);
    loop {
        let start = Instant::now();
        while start.elapsed() < every {
            if done.load(Ordering::SeqCst) {
                return None;
            }
            std::thread::sleep(slice);
        }
        if done.load(Ordering::SeqCst) {
            return None;
        }
        let missing = check();
        if !missing.is_empty() {
            stop.store(true, Ordering::SeqCst);
            return Some(missing);
        }
    }
}

/// The session note for rules found missing mid-session.
pub(crate) fn isolation_lost_note(tap: &str, missing: &[String]) -> String {
    format!(
        "network isolation lost: {} firewall rule(s) for {tap} disappeared during the session \
         (a firewall reload or flush), so the VM was killed at once and the final memory \
         check was skipped. Evidence from the last few seconds before that was taken \
         without isolation. First missing rule: {}",
        missing.len(),
        missing.first().map(String::as_str).unwrap_or("")
    )
}

/// Runs `f` (the console bridge or the wait loop) while a second thread
/// checks every [`RULE_CHECK_EVERY`] that each of `h`'s firewall rules is
/// still in place. A missing rule sets `stop`, which ends the session and
/// stops the VM; the second value is then the note saying isolation was
/// lost. A check that cannot run counts as a missing rule (fail closed).
pub fn while_isolated<T>(
    h: &NetHandle,
    stop: &AtomicBool,
    f: impl FnOnce() -> T,
) -> (T, Option<String>) {
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let watcher = s.spawn(|| watch_rules(|| h.missing_rules(), &done, stop, RULE_CHECK_EVERY));
        // Set even when `f` panics: the scope joins the watcher before the
        // panic goes on, and the watcher only ends once `done` is set.
        struct SetOnDrop<'a>(&'a AtomicBool);
        impl Drop for SetOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let guard = SetOnDrop(&done);
        let out = f();
        drop(guard);
        let lost = watcher.join().ok().flatten();
        (out, lost.map(|m| isolation_lost_note(&h.tap, &m)))
    })
}

/// Checks that `iptables` works and says which backend it drives.
fn iptables_backend() -> io::Result<&'static str> {
    let v = host_out(&["iptables", "--version"]).map_err(|e| {
        io::Error::other(format!(
            "iptables is needed for the sandbox network ({e}); install the iptables package"
        ))
    })?;
    Ok(if v.contains("nf_tables") {
        "nf_tables"
    } else {
        "legacy"
    })
}

fn other_taps_exist(ours: &str) -> bool {
    fs::read_dir("/sys/class/net")
        .map(|d| {
            d.flatten().any(|e| {
                let n = e.file_name();
                let n = n.to_string_lossy();
                n.starts_with("fc-") && n != ours
            })
        })
        .unwrap_or(false)
}

fn forward_is_on() -> io::Result<bool> {
    Ok(fs::read_to_string(IP_FORWARD)?.trim() != "0")
}

fn write_forward_marker() -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    fs::create_dir_all(Path::new(FORWARD_MARKER).parent().unwrap_or(Path::new("/")))?;
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(FORWARD_MARKER)
    {
        Ok(mut f) => f.write_all(b"0\n"),
        // A concurrent session recorded it first; same original value.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn restore_forward_from_marker() -> io::Result<()> {
    let v = fs::read_to_string(FORWARD_MARKER)?;
    let v = match v.trim() {
        "0" => "0",
        "1" => "1",
        other => {
            return Err(io::Error::other(format!(
                "{FORWARD_MARKER} holds {other:?}, not 0 or 1"
            )));
        }
    };
    fs::write(IP_FORWARD, format!("{v}\n"))?;
    fs::remove_file(FORWARD_MARKER)
}

/// `/run/fuuin/<id>.net`: what a startup sweep needs to clean up after this
/// session if it crashes and its tap has lost its address.
pub(crate) fn net_note_path(session_id: &str) -> PathBuf {
    Path::new(super::session::SESSION_ROOT).join(format!("{session_id}.net"))
}

/// The note's text: `tap=`, `subnet=`, `iface=` lines (`iface` is empty
/// for `--no-net`).
pub(crate) fn net_note(tap: &str, subnet: &str, iface: &str) -> String {
    format!("tap={tap}\nsubnet={subnet}\niface={iface}\n")
}

/// `(tap, subnet, iface)` from a note; `None` without a tap or subnet.
pub fn parse_net_note(text: &str) -> Option<(String, String, String)> {
    let (mut tap, mut subnet, mut iface) = (None, None, None);
    for line in text.lines() {
        match line.split_once('=') {
            Some(("tap", v)) => tap = Some(v.to_string()),
            Some(("subnet", v)) => subnet = Some(v.to_string()),
            Some(("iface", v)) => iface = Some(v.to_string()),
            _ => {}
        }
    }
    let tap = tap.filter(|t| !t.is_empty())?;
    let subnet = subnet.filter(|t| !t.is_empty())?;
    Some((tap, subnet, iface.unwrap_or_default()))
}

fn write_net_note(path: &Path, text: &str) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(text.as_bytes())
}

/// A session's tap device and firewall rules. Removed by
/// [`NetHandle::teardown`] or on drop.
#[derive(Debug)]
pub struct NetHandle {
    tap: String,
    mac: String,
    guest: GuestNet,
    backend: &'static str,
    tap_created: bool,
    /// Cleanup commands for the rules actually added, in removal order.
    cleanup: Vec<Vec<String>>,
    /// This session turned `ip_forward` on (from 0).
    changed_forward: bool,
    /// The `.net` note, while it exists.
    note: Option<PathBuf>,
    /// Rules were kept or failed to go: the note stays for the sweep.
    left_behind: bool,
}

impl NetHandle {
    /// Host tap device name.
    pub fn tap(&self) -> &str {
        &self.tap
    }

    /// The guest NIC's MAC.
    pub fn mac(&self) -> &str {
        &self.mac
    }

    /// Address, gateway and DNS for the guest's kernel command line.
    pub fn guest(&self) -> &GuestNet {
        &self.guest
    }

    /// Which iptables backend the rules went through.
    pub fn backend(&self) -> &str {
        self.backend
    }

    /// The session's rules (in `iptables -C` form) that are no longer in
    /// place, or whose check could not run.
    pub fn missing_rules(&self) -> Vec<String> {
        self.cleanup
            .iter()
            .map(|r| to_check(r))
            .filter(|c| host(c).is_err())
            .map(|c| c.join(" "))
            .collect()
    }

    /// Fail-closed teardown. Deletes the tap first; removes the firewall
    /// rules only once the tap is gone *and* `vm_stopped` says Firecracker
    /// is down. Otherwise the rules stay in place (they keep isolating
    /// anything still attached) and the error names what was left and the
    /// exact commands to clear it; the handle then forgets them, so later
    /// calls do not remove them either. `ip_forward` is handed back (see
    /// [`forward_teardown_action`]) once the tap is gone. Idempotent.
    pub fn teardown(&mut self, vm_stopped: bool) -> io::Result<()> {
        let mut problems: Vec<String> = Vec::new();
        if self.tap_created {
            match host(&argv(&["ip", "link", "del", "dev", &self.tap])) {
                Ok(()) => self.tap_created = false,
                Err(e) => problems.push(format!("tap {} not removed: {e}", self.tap)),
            }
        }
        if !self.cleanup.is_empty() {
            if vm_stopped && !self.tap_created {
                let mut left = Vec::new();
                for rule in std::mem::take(&mut self.cleanup) {
                    // A rule a firewall reload or flush already removed is
                    // done, not a problem.
                    if let Err(e) = host(&rule)
                        && !rule_absent(&rule)
                    {
                        problems.push(e.to_string());
                        left.push(rule);
                    }
                }
                self.left_behind |= !left.is_empty();
                self.cleanup = left;
            } else {
                let why = if vm_stopped {
                    "the tap could not be removed"
                } else {
                    "the MicroVM may still be running"
                };
                let mut msg = format!(
                    "firewall rules for {} were kept because {why}. Once no firecracker \
                     process remains, clear them with:",
                    self.tap
                );
                if self.tap_created {
                    msg.push_str(&format!("\n  ip link del dev {}", self.tap));
                }
                for rule in std::mem::take(&mut self.cleanup) {
                    msg.push_str("\n  ");
                    msg.push_str(&rule.join(" "));
                }
                self.left_behind = true;
                problems.push(msg);
            }
        }
        if !self.tap_created {
            let marker = Path::new(FORWARD_MARKER).exists();
            let action =
                forward_teardown_action(marker, other_taps_exist(&self.tap), self.changed_forward);
            let done = match action {
                ForwardTeardown::Keep => Ok(()),
                ForwardTeardown::RestoreFromMarker => restore_forward_from_marker(),
                ForwardTeardown::RestoreOff => fs::write(IP_FORWARD, "0\n"),
            };
            match done {
                Ok(()) => self.changed_forward = false,
                Err(e) => problems.push(format!("ip_forward not restored: {e}")),
            }
        }
        if !self.tap_created
            && self.cleanup.is_empty()
            && !self.left_behind
            && let Some(note) = &self.note
        {
            match fs::remove_file(note) {
                Ok(()) => self.note = None,
                Err(e) if e.kind() == io::ErrorKind::NotFound => self.note = None,
                Err(e) => problems.push(format!("{} not removed: {e}", note.display())),
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(problems.join("\n")))
        }
    }

    fn add_rules(&mut self, choice: NetChoice, subnet: &str, iface: &str) -> io::Result<()> {
        let dns = self.guest.dns.clone();
        let up = rules_for(choice, &self.tap, subnet, iface, &dns);
        let mut down = rules_cleanup_for(choice, &self.tap, subnet, iface, &dns);
        // `down` is newest-first; pair each rule with its own removal and
        // track only rules that were actually added.
        down.reverse();
        for (rule, undo) in up.iter().zip(down) {
            host(rule)?;
            self.cleanup.insert(0, undo);
        }
        Ok(())
    }
}

impl Drop for NetHandle {
    /// The runner declares the Firecracker guard after this handle, so it
    /// is dropped (stopped and reaped) first; hence `vm_stopped = true`.
    /// Rules already kept by an explicit teardown stay kept.
    fn drop(&mut self) {
        if let Err(e) = self.teardown(true) {
            eprintln!("error: guest network teardown: {e}");
        }
    }
}

/// `iptables -S OUTPUT 1` line of the rule that drops every packet sent by
/// the jailer's user `uid`.
pub(crate) fn jail_output_rule(uid: u32) -> String {
    format!("-A OUTPUT -m owner --uid-owner {uid} -j DROP")
}

/// Put [`jail_output_rule`] first in OUTPUT for IPv4, and for IPv6 when the
/// host has it, unless it already is. Firecracker runs as the jailer's user
/// and needs no sockets of its own (the tap and vsock do not pass through
/// OUTPUT), so code that escaped Firecracker and the jailer cannot reach the
/// internet, the LAN or the host's own services from there: on macOS that
/// includes the Mac's loopback behind Lima's 192.168.5.2, on Windows the
/// WSL2 NAT gateway. The rule is left in place after the session, like a
/// host setting, and is checked again before every session.
fn lock_jail_output() -> io::Result<()> {
    let want = jail_output_rule(JAIL_UID);
    let uid = JAIL_UID.to_string();
    let ipv6 = Path::new("/proc/net/if_inet6").exists();
    for tool in ["iptables", "ip6tables"] {
        if tool == "ip6tables" && !ipv6 {
            continue;
        }
        let first = || {
            host_out(&[tool, "-w", "-S", "OUTPUT", "1"])
                .map(|o| o.trim().to_string())
                .unwrap_or_default()
        };
        if first() != want {
            host(&argv(&[
                tool,
                "-w",
                "-I",
                "OUTPUT",
                "1",
                "-m",
                "owner",
                "--uid-owner",
                &uid,
                "-j",
                "DROP",
            ]))?;
        }
        let got = first();
        if got != want {
            return Err(io::Error::other(format!(
                "{tool}: could not put the jailer's outbound drop rule first in OUTPUT (first rule is {got:?})"
            )));
        }
    }
    Ok(())
}

/// Host-wide lock serialising [`setup_net`] across concurrent sessions.
pub(crate) const NET_LOCK: &str = "/run/fuuin/net.lock";

/// Opens (creating it 0600 if needed, never through a symlink) and takes
/// an exclusive `flock` on `path`, held until the returned file is closed.
/// The file is never unlinked, so every session locks the same inode. The
/// descriptor is close-on-exec, so `ip` and `iptables` do not inherit it.
pub(crate) fn lock_net_setup(path: &Path) -> io::Result<fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    loop {
        // SAFETY: flock on a descriptor we own; no memory is passed.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(f);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::other(format!(
                "could not lock {}: {e}",
                path.display()
            )));
        }
    }
}

/// Creates the session's tap (owned by the jailer uid), addresses it, and
/// adds the firewall rules for `choice`. On error everything already done
/// is undone.
pub fn setup_net(session_id: &str, choice: NetChoice) -> io::Result<NetHandle> {
    // Held until this function returns, after the host address is on the
    // tap: picking a free 172.16.<x>.0/30 reads the addresses in use and
    // claims one only at the end, so two sessions starting together could
    // otherwise pick the same subnet and mix each other's traffic and pcap.
    // It also keeps concurrent runs from racing on the OUTPUT rule below.
    let _net_lock = lock_net_setup(Path::new(NET_LOCK))?;
    let backend = iptables_backend()?;
    lock_jail_output()?;
    let tap = tap_name(session_id);
    if Path::new("/sys/class/net").join(&tap).exists() {
        return Err(io::Error::other(format!(
            "network device {tap} already exists"
        )));
    }
    let used = used_octets(&host_out(&["ip", "-o", "-4", "addr", "show"])?);
    let octet = pick_octet(session_id, &used)
        .ok_or_else(|| io::Error::other("no free 172.16.<x>.0/30 subnet for the guest"))?;
    let iface = match choice {
        NetChoice::On => parse_default_iface(&host_out(&["ip", "-o", "route", "show", "default"])?)
            .ok_or_else(|| {
                io::Error::other("the host has no default route; --net cannot reach the internet")
            })?,
        // Off rules never name the outbound interface.
        NetChoice::Off => String::new(),
    };
    let dns = match choice {
        NetChoice::On => host_nameserver(),
        NetChoice::Off => None,
    };
    let mut h = NetHandle {
        tap: tap.clone(),
        mac: random_mac(),
        guest: guest_net(octet, choice, dns.as_deref()),
        backend,
        tap_created: false,
        cleanup: Vec::new(),
        changed_forward: false,
        note: None,
        left_behind: false,
    };
    let subnet = format!("172.16.{octet}.0/30");
    let (uid, gid) = (JAIL_UID.to_string(), JAIL_GID.to_string());
    host(&argv(&[
        "ip", "tuntap", "add", "dev", &tap, "mode", "tap", "user", &uid, "group", &gid,
    ]))?;
    h.tap_created = true;
    let note = net_note_path(session_id);
    h.note = Some(note.clone());
    write_net_note(&note, &net_note(&tap, &subnet, &iface))?;
    // IPv4 only: no link-local IPv6 path between guest and host.
    fs::write(format!("/proc/sys/net/ipv6/conf/{tap}/disable_ipv6"), "1\n").or_else(|e| {
        if Path::new("/proc/sys/net/ipv6").exists() {
            Err(e)
        } else {
            Ok(())
        }
    })?;
    // Strict reverse-path filtering: the kernel drops packets from the tap
    // whose source does not route back through it. The kernel uses the
    // larger of `all` and the device value, so a host with all=2 (loose,
    // Ubuntu's default) stays loose here; the source-pinning rules in
    // `rules_for` enforce it in that case.
    fs::write(format!("/proc/sys/net/ipv4/conf/{tap}/rp_filter"), "1\n")?;
    // Rules before the link comes up, so no packet passes unfiltered.
    h.add_rules(choice, &subnet, &iface)?;
    let marker = Path::new(FORWARD_MARKER).exists();
    if let ForwardSetup::Enable { write_marker } =
        forward_setup_action(choice, forward_is_on()?, marker)
    {
        if write_marker {
            write_forward_marker()?;
        }
        h.changed_forward = true;
        fs::write(IP_FORWARD, "1\n")?;
    }
    let host_addr = format!("172.16.{octet}.1/30");
    host(&argv(&["ip", "addr", "add", &host_addr, "dev", &tap]))?;
    host(&argv(&["ip", "link", "set", "dev", &tap, "up"]))?;
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jail_output_rule_matches_iptables_s_output() {
        assert_eq!(
            jail_output_rule(60_500),
            "-A OUTPUT -m owner --uid-owner 60500 -j DROP"
        );
    }

    fn parse_mac(m: &str) -> Vec<u8> {
        let parts: Vec<&str> = m.split(':').collect();
        assert_eq!(parts.len(), 6, "{m}");
        parts
            .iter()
            .map(|p| {
                assert_eq!(p.len(), 2, "{m}");
                assert!(
                    p.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "{m}"
                );
                u8::from_str_radix(p, 16).unwrap()
            })
            .collect()
    }

    #[test]
    fn oui_list_is_real_unicast_global() {
        assert!(VENDOR_OUIS.len() >= 8);
        for o in VENDOR_OUIS {
            assert_eq!(o[0] & 0b11, 0, "{o:02x?} has the multicast or local bit");
        }
    }

    #[test]
    fn random_mac_uses_a_vendor_oui() {
        let mut lows = std::collections::HashSet::new();
        for _ in 0..200 {
            let m = random_mac();
            let b = parse_mac(&m);
            assert!(
                VENDOR_OUIS.contains(&[b[0], b[1], b[2]]),
                "{m} not from the vendor list"
            );
            assert_eq!(b[0] & 0b10, 0, "{m} locally administered");
            assert_eq!(b[0] & 0b01, 0, "{m} multicast");
            assert!(!m.starts_with("06:00:ac:10:00"), "{m} Firecracker default");
            lows.insert([b[3], b[4], b[5]]);
        }
        assert!(lows.len() > 150, "lower bytes not random enough");
    }

    #[test]
    fn net_note_round_trip() {
        let text = net_note("fc-a1b2c3", "172.16.33.0/30", "eth0");
        assert_eq!(text, "tap=fc-a1b2c3\nsubnet=172.16.33.0/30\niface=eth0\n");
        assert_eq!(
            parse_net_note(&text),
            Some((
                "fc-a1b2c3".to_string(),
                "172.16.33.0/30".to_string(),
                "eth0".to_string()
            ))
        );
        // Off sessions name no outbound interface.
        let off = net_note("fc-a1b2c3", "172.16.33.0/30", "");
        assert_eq!(parse_net_note(&off).map(|t| t.2), Some(String::new()));
        assert_eq!(parse_net_note("tap=fc-a1b2c3\n"), None);
        assert_eq!(parse_net_note(""), None);
    }

    #[test]
    fn tap_name_from_session_id() {
        assert_eq!(tap_name("a1b2c3d4e5f6"), "fc-a1b2c3");
        assert!(tap_name("a1b2c3d4e5f6").len() <= 15, "IFNAMSIZ");
    }

    #[test]
    fn subnet_octet_is_deterministic_and_in_range() {
        for id in [
            "000000000000",
            "ffffffffffff",
            "a1b2c3d4e5f6",
            "fe0000000000",
            "zz",
        ] {
            let x = subnet_octet(id);
            assert_eq!(x, subnet_octet(id));
            assert!((1..=254).contains(&x), "{id} -> {x}");
        }
        assert_ne!(subnet_octet("0001aa000000"), subnet_octet("0002aa000000"));
    }

    #[test]
    fn pick_octet_skips_used() {
        let id = "a1b2c3d4e5f6";
        let x = subnet_octet(id);
        assert_eq!(pick_octet(id, &[]), Some(x));
        let y = pick_octet(id, &[x]).unwrap();
        assert_ne!(y, x);
        assert!((1..=254).contains(&y));
        let all: Vec<u8> = (1..=254).collect();
        assert_eq!(pick_octet(id, &all), None);
    }

    #[test]
    fn used_octets_from_ip_addr() {
        let out = "1: lo    inet 127.0.0.1/8 scope host lo\n\
                   2: eth0    inet 192.168.5.15/24 brd 192.168.5.255 scope global eth0\n\
                   7: fc-a1b2c3    inet 172.16.33.1/30 scope global fc-a1b2c3\n\
                   8: br0    inet 172.17.0.1/16 scope global br0\n\
                   9: fc-ffffff    inet 172.16.200.1/30 scope global fc-ffffff\n";
        assert_eq!(used_octets(out), vec![33, 200]);
    }

    #[test]
    fn default_iface_parse() {
        let r = "default via 192.168.5.2 dev eth0 proto dhcp src 192.168.5.15 metric 200 \n";
        assert_eq!(parse_default_iface(r).as_deref(), Some("eth0"));
        assert_eq!(parse_default_iface(""), None);
        assert_eq!(parse_default_iface("default via 1.2.3.4\n"), None);
    }

    #[test]
    fn nameserver_parse_skips_loopback() {
        let stub = "# comment\nnameserver 127.0.0.53\noptions edns0\n";
        assert_eq!(parse_nameserver(stub, &[]), None);
        let up =
            "nameserver 127.0.0.53\nnameserver ::1\nnameserver 192.168.5.2\nnameserver 8.8.8.8\n";
        assert_eq!(parse_nameserver(up, &[]).as_deref(), Some("192.168.5.2"));
        assert_eq!(parse_nameserver("nameserver 1.2.3\n", &[]), None);
    }

    #[test]
    fn nameserver_parse_skips_host_local_addresses() {
        // WSL2 with DNS tunneling: the resolver sits on the host's `lo`.
        let ip = "1: lo    inet 127.0.0.1/8 scope host lo\n\
                  1: lo    inet 10.255.255.254/32 brd 10.255.255.254 scope global lo\n\
                  2: eth0    inet 172.29.1.5/20 brd 172.29.15.255 scope global eth0\n";
        let local = local_ipv4s(ip);
        assert_eq!(local, vec!["127.0.0.1", "10.255.255.254", "172.29.1.5"]);
        assert_eq!(
            parse_nameserver("nameserver 10.255.255.254\n", &local),
            None
        );
        let two = "nameserver 172.29.1.5\nnameserver 172.29.0.1\n";
        assert_eq!(parse_nameserver(two, &local).as_deref(), Some("172.29.0.1"));
        // With no usable one the guest falls back to 1.1.1.1.
        let ns = parse_nameserver("nameserver 10.255.255.254\n", &local);
        assert_eq!(guest_net(7, NetChoice::On, ns.as_deref()).dns, "1.1.1.1");
    }

    #[test]
    fn check_form_of_add_and_delete_commands() {
        let on = rules_for(NetChoice::On, "fc-abc", "172.16.9.0/30", "eth0", "1.1.1.1");
        let off = rules_cleanup_for(NetChoice::Off, "fc-abc", "172.16.9.0/30", "", "");
        for rule in on.iter().chain(&off) {
            let c = to_check(rule);
            assert_eq!(c.len(), rule.len());
            assert_eq!(c.iter().filter(|a| *a == "-C").count(), 1, "{c:?}");
            assert!(!c.iter().any(|a| a == "-I" || a == "-A" || a == "-D"));
            assert_eq!(c[1], "-w");
        }
        let del = argv(&[
            "iptables",
            "-w",
            "-t",
            "raw",
            "-D",
            "PREROUTING",
            "-i",
            "t",
            "-j",
            "DROP",
        ]);
        let chk = argv(&[
            "iptables",
            "-w",
            "-t",
            "raw",
            "-C",
            "PREROUTING",
            "-i",
            "t",
            "-j",
            "DROP",
        ]);
        assert_eq!(to_check(&del), chk);
    }

    #[test]
    fn watch_rules_stops_the_session_on_a_missing_rule() {
        use std::sync::atomic::AtomicUsize;
        let calls = AtomicUsize::new(0);
        let (done, stop) = (AtomicBool::new(false), AtomicBool::new(false));
        let check = || {
            if calls.fetch_add(1, Ordering::SeqCst) < 2 {
                Vec::new()
            } else {
                vec!["iptables -w -C INPUT -i fc-abc -j DROP".to_string()]
            }
        };
        let got = watch_rules(check, &done, &stop, Duration::from_millis(1));
        assert_eq!(got.map(|m| m.len()), Some(1));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(stop.load(Ordering::SeqCst));
    }

    #[test]
    fn watch_rules_ends_quietly_when_the_session_does() {
        let (done, stop) = (AtomicBool::new(true), AtomicBool::new(false));
        let got = watch_rules(|| vec!["x".into()], &done, &stop, Duration::from_millis(1));
        assert_eq!(got, None);
        assert!(!stop.load(Ordering::SeqCst));
    }

    #[test]
    fn while_isolated_ends_with_the_session_and_no_note() {
        // Never dropped: its teardown would touch the host's ip_forward.
        let h = std::mem::ManuallyDrop::new(NetHandle {
            tap: "fc-test00".into(),
            mac: String::new(),
            guest: guest_net(9, NetChoice::Off, None),
            backend: "legacy",
            tap_created: false,
            cleanup: Vec::new(),
            changed_forward: false,
            note: None,
            left_behind: false,
        });
        let stop = AtomicBool::new(false);
        let (v, lost) = while_isolated(&h, &stop, || 42);
        assert_eq!((v, lost), (42, None));
        assert!(!stop.load(Ordering::SeqCst));
    }

    #[test]
    fn isolation_lost_note_names_the_tap_and_a_rule() {
        let n = isolation_lost_note("fc-abc", &["iptables -w -C INPUT -i fc-abc -j DROP".into()]);
        assert!(n.starts_with("network isolation lost: 1 firewall rule(s) for fc-abc"));
        assert!(n.contains("the VM was killed at once"));
        assert!(n.ends_with("iptables -w -C INPUT -i fc-abc -j DROP"));
        assert!(!n.contains('\n'));
    }

    #[test]
    fn guest_net_both_modes() {
        let on = guest_net(33, NetChoice::On, Some("192.168.5.2"));
        assert_eq!(on.addr, "172.16.33.2/30");
        assert_eq!(on.gw, "172.16.33.1");
        assert_eq!(on.dns, "192.168.5.2");
        assert_eq!(guest_net(33, NetChoice::On, None).dns, "1.1.1.1");
        let off = guest_net(33, NetChoice::Off, Some("192.168.5.2"));
        assert_eq!(off.addr, "172.16.33.2/30");
        assert_eq!(off.dns, "172.16.33.1", "--no-net DNS is the gateway");
    }

    /// Literal expected argv lists, one command per line (no argument
    /// contains a space).
    fn lines(text: &str) -> Vec<Vec<String>> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| l.split(' ').map(str::to_string).collect())
            .collect()
    }

    const TAP: &str = "fc-a1b2c3";
    const NET: &str = "172.16.33.0/30";

    #[test]
    fn rules_on_exact() {
        let expected = lines(
            "iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 240.0.0.0/4 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 224.0.0.0/4 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 203.0.113.0/24 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 198.51.100.0/24 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 198.18.0.0/15 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 192.0.2.0/24 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 192.0.0.0/24 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 0.0.0.0/8 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 127.0.0.0/8 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 100.64.0.0/10 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 169.254.0.0/16 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 192.168.0.0/16 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 172.16.0.0/12 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -d 10.0.0.0/8 -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -s 172.16.33.2 -d 192.168.5.2 -p tcp --dport 53 -j ACCEPT
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -s 172.16.33.2 -d 192.168.5.2 -p udp --dport 53 -j ACCEPT
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -m addrtype --dst-type LOCAL -j DROP
             iptables -w -t raw -I PREROUTING -i fc-a1b2c3 ! -s 172.16.33.2 -j DROP
             iptables -w -I INPUT -i fc-a1b2c3 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -j DROP
             iptables -w -I FORWARD -o fc-a1b2c3 -j DROP
             iptables -w -t nat -A POSTROUTING -s 172.16.33.0/30 -o eth0 -j MASQUERADE
             iptables -w -I FORWARD -i eth0 -o fc-a1b2c3 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
             iptables -w -I FORWARD -i fc-a1b2c3 -s 172.16.33.2 -o eth0 -j ACCEPT
             iptables -w -I FORWARD -i fc-a1b2c3 -d 240.0.0.0/4 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 224.0.0.0/4 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 203.0.113.0/24 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 198.51.100.0/24 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 198.18.0.0/15 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 192.0.2.0/24 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 192.0.0.0/24 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 0.0.0.0/8 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 127.0.0.0/8 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 100.64.0.0/10 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 169.254.0.0/16 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 192.168.0.0/16 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 172.16.0.0/12 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -d 10.0.0.0/8 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -s 172.16.33.2 -d 192.168.5.2 -p tcp --dport 53 -j ACCEPT
             iptables -w -I FORWARD -i fc-a1b2c3 -s 172.16.33.2 -d 192.168.5.2 -p udp --dport 53 -j ACCEPT
             iptables -w -I FORWARD -i fc-a1b2c3 ! -s 172.16.33.2 -j DROP",
        );
        assert_eq!(
            rules_for(NetChoice::On, TAP, NET, "eth0", "192.168.5.2"),
            expected
        );
    }

    #[test]
    fn rules_off_exact() {
        let expected = lines(
            "iptables -w -t raw -I PREROUTING -i fc-a1b2c3 -j DROP
             iptables -w -I FORWARD -i fc-a1b2c3 -j DROP
             iptables -w -I FORWARD -o fc-a1b2c3 -j DROP
             iptables -w -I INPUT -i fc-a1b2c3 -j DROP
             ip6tables -w -t raw -I PREROUTING -i fc-a1b2c3 -j DROP
             ip6tables -w -I FORWARD -i fc-a1b2c3 -j DROP
             ip6tables -w -I FORWARD -o fc-a1b2c3 -j DROP
             ip6tables -w -I INPUT -i fc-a1b2c3 -j DROP",
        );
        // iface and dns play no part in Off.
        assert_eq!(rules_for(NetChoice::Off, TAP, NET, "", ""), expected);
        assert_eq!(
            rules_for(NetChoice::Off, TAP, NET, "eth0", "1.1.1.1"),
            expected
        );
    }

    #[test]
    fn cleanup_on_removes_every_rule_in_reverse() {
        let up = rules_for(NetChoice::On, TAP, NET, "eth0", "192.168.5.2");
        let down = rules_cleanup_for(NetChoice::On, TAP, NET, "eth0", "192.168.5.2");
        assert_eq!(down.len(), up.len());
        for (rule, undo) in up.iter().rev().zip(&down) {
            assert_eq!(&to_delete(rule), undo);
            assert!(!undo.iter().any(|a| a == "-I" || a == "-A"), "{undo:?}");
        }
        let has = |l: &str| down.contains(&lines(l)[0]);
        // Newest first: the anti-spoof DROP goes first, the raw table last.
        assert_eq!(
            down[0],
            lines("iptables -w -D FORWARD -i fc-a1b2c3 ! -s 172.16.33.2 -j DROP")[0]
        );
        assert_eq!(
            down.last().unwrap(),
            &lines("iptables -w -t raw -D PREROUTING -i fc-a1b2c3 -d 240.0.0.0/4 -j DROP")[0]
        );
        assert!(has(
            "iptables -w -t raw -D PREROUTING -i fc-a1b2c3 ! -s 172.16.33.2 -j DROP"
        ));
        assert!(has(
            "iptables -w -t raw -D PREROUTING -i fc-a1b2c3 -m addrtype --dst-type LOCAL -j DROP"
        ));
        assert!(has("iptables -w -D FORWARD -o fc-a1b2c3 -j DROP"));
        assert!(has("iptables -w -D FORWARD -i fc-a1b2c3 -j DROP"));
        assert!(has(
            "iptables -w -t nat -D POSTROUTING -s 172.16.33.0/30 -o eth0 -j MASQUERADE"
        ));
        assert!(has("iptables -w -D INPUT -i fc-a1b2c3 -j DROP"));
    }

    #[test]
    fn cleanup_off_exact() {
        let expected = lines(
            "ip6tables -w -D INPUT -i fc-a1b2c3 -j DROP
             ip6tables -w -D FORWARD -o fc-a1b2c3 -j DROP
             ip6tables -w -D FORWARD -i fc-a1b2c3 -j DROP
             ip6tables -w -t raw -D PREROUTING -i fc-a1b2c3 -j DROP
             iptables -w -D INPUT -i fc-a1b2c3 -j DROP
             iptables -w -D FORWARD -o fc-a1b2c3 -j DROP
             iptables -w -D FORWARD -i fc-a1b2c3 -j DROP
             iptables -w -t raw -D PREROUTING -i fc-a1b2c3 -j DROP",
        );
        assert_eq!(
            rules_cleanup_for(NetChoice::Off, TAP, NET, "", ""),
            expected
        );
    }

    /// Applies `rules` the way iptables would (`-I` to the top, `-A` to the
    /// bottom) and returns each chain's resulting order, keyed by
    /// `tool table chain`, with the rule's match and target words only.
    fn chains(rules: &[Vec<String>]) -> std::collections::HashMap<String, Vec<String>> {
        let mut out: std::collections::HashMap<String, Vec<String>> = Default::default();
        for r in rules {
            let (table, rest) = if r[2] == "-t" {
                (r[3].as_str(), &r[4..])
            } else {
                ("filter", &r[2..])
            };
            let key = format!("{} {table} {}", r[0], rest[1]);
            let body = rest[2..].join(" ");
            let chain = out.entry(key).or_default();
            match rest[0].as_str() {
                "-I" => chain.insert(0, body),
                "-A" => chain.push(body),
                other => panic!("unexpected {other}"),
            }
        }
        out
    }

    #[test]
    fn on_chain_order_pins_source_and_denies_by_default() {
        let c = chains(&rules_for(NetChoice::On, TAP, NET, "eth0", "192.168.5.2"));
        let fwd = &c["iptables filter FORWARD"];
        // Spoofed sources are dropped before anything can accept them.
        assert_eq!(fwd[0], "-i fc-a1b2c3 ! -s 172.16.33.2 -j DROP");
        // DNS to the session resolver comes before the range DROPs (the
        // Lima resolver 192.168.5.2 is in 192.168.0.0/16).
        let pos = |want: &str| fwd.iter().position(|r| r == want).expect(want);
        let dns = pos("-i fc-a1b2c3 -s 172.16.33.2 -d 192.168.5.2 -p udp --dport 53 -j ACCEPT");
        let lan = pos("-i fc-a1b2c3 -d 192.168.0.0/16 -j DROP");
        let fake_ip = pos("-i fc-a1b2c3 -d 198.18.0.0/15 -j DROP");
        let out = pos("-i fc-a1b2c3 -s 172.16.33.2 -o eth0 -j ACCEPT");
        let back = pos("-i eth0 -o fc-a1b2c3 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT");
        let no_new_in = pos("-o fc-a1b2c3 -j DROP");
        let rest_out = pos("-i fc-a1b2c3 -j DROP");
        assert!(dns < lan && dns < fake_ip);
        assert!(lan < out && fake_ip < out);
        assert!(out < back && back < no_new_in);
        assert!(out < rest_out);
        // The catch-all DROPs are the last two tap rules.
        assert_eq!(fwd.len() - 2, no_new_in.min(rest_out));
        // Every ACCEPT from the tap names the guest's own address.
        for r in fwd
            .iter()
            .filter(|r| r.starts_with("-i fc-") && r.ends_with("ACCEPT"))
        {
            assert!(r.contains("-s 172.16.33.2 "), "{r}");
        }

        let raw = &c["iptables raw PREROUTING"];
        assert_eq!(raw[0], "-i fc-a1b2c3 ! -s 172.16.33.2 -j DROP");
        assert_eq!(raw[1], "-i fc-a1b2c3 -m addrtype --dst-type LOCAL -j DROP");
        assert!(raw[2].ends_with("--dport 53 -j ACCEPT"));
        assert!(raw[3].ends_with("--dport 53 -j ACCEPT"));
        assert_eq!(raw.len(), 4 + BLOCKED_RANGES.len());
        for r in &raw[4..] {
            assert!(r.ends_with("-j DROP"), "{r}");
        }
        assert_eq!(c["iptables filter INPUT"], ["-i fc-a1b2c3 -j DROP"]);
        assert_eq!(
            c["iptables nat POSTROUTING"],
            ["-s 172.16.33.0/30 -o eth0 -j MASQUERADE"]
        );
        assert_eq!(c.len(), 4, "{:?}", c.keys());
    }

    /// A crashed session's rules are removed by the startup sweep, which
    /// lists each swept table and matches rules naming the tap (or the
    /// MASQUERADE for its subnet). Every rule `rules_for` adds must be one
    /// it finds.
    #[test]
    fn sweep_finds_every_rule_a_session_adds() {
        use super::super::sweep::{SWEPT_TABLES, masquerade_rules, rules_naming_tap};
        for choice in [NetChoice::On, NetChoice::Off] {
            let c = chains(&rules_for(choice, TAP, NET, "eth0", "192.168.5.2"));
            let mut total = 0;
            for (key, rules) in &c {
                let mut k = key.split(' ');
                let (_tool, table, chain) = (k.next(), k.next().unwrap(), k.next().unwrap());
                assert!(SWEPT_TABLES.contains(&table), "{key} not swept");
                // `iptables -S` style listing; it prints `!` before the flag.
                let listing: String = rules.iter().map(|r| format!("-A {chain} {r}\n")).collect();
                let found =
                    rules_naming_tap(&listing, TAP).len() + masquerade_rules(&listing, NET).len();
                assert_eq!(found, rules.len(), "{key}: {listing}");
                total += found;
            }
            assert_eq!(
                total,
                rules_for(choice, TAP, NET, "eth0", "192.168.5.2").len()
            );
        }
    }

    #[test]
    fn off_drops_the_tap_in_raw_before_any_other_table() {
        let c = chains(&rules_for(NetChoice::Off, TAP, NET, "", ""));
        for tool in ["iptables", "ip6tables"] {
            assert_eq!(
                c[&format!("{tool} raw PREROUTING")],
                ["-i fc-a1b2c3 -j DROP"]
            );
            assert_eq!(c[&format!("{tool} filter INPUT")], ["-i fc-a1b2c3 -j DROP"]);
            assert_eq!(
                c[&format!("{tool} filter FORWARD")],
                ["-o fc-a1b2c3 -j DROP", "-i fc-a1b2c3 -j DROP"]
            );
        }
    }

    #[test]
    fn blocked_ranges_cover_iana_special_purpose_space() {
        for r in [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ] {
            assert!(BLOCKED_RANGES.contains(&r), "{r} missing");
        }
        for r in BLOCKED_RANGES {
            let (ip, len) = r.split_once('/').unwrap();
            let ip: std::net::Ipv4Addr = ip.parse().unwrap();
            let len: u32 = len.parse().unwrap();
            assert!((1..=32).contains(&len), "{r}");
            assert_eq!(
                u32::from(ip) & !(u32::MAX << (32 - len)),
                0,
                "{r} not a network"
            );
        }
    }

    #[test]
    fn guest_ip_of_subnet() {
        assert_eq!(guest_ip("172.16.33.0/30").as_deref(), Some("172.16.33.2"));
        assert_eq!(guest_ip("172.16.254.0/30").as_deref(), Some("172.16.254.2"));
        assert_eq!(guest_ip("172.16.33.4/30").as_deref(), Some("172.16.33.6"));
        assert_eq!(guest_ip("172.16.33.1/30"), None);
        assert_eq!(guest_ip("172.16.33.0/24"), None);
        assert_eq!(guest_ip(""), None);
        // An unparsable subnet pins the tap to an address nothing sends from.
        let r = rules_for(NetChoice::On, TAP, "bogus", "eth0", "1.1.1.1");
        assert!(
            r.iter().any(|a| a.join(" ")
                == "iptables -w -I FORWARD -i fc-a1b2c3 ! -s 255.255.255.255 -j DROP")
        );
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fuuin-net-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// Whether a fresh descriptor can take the lock on `path` right now.
    fn can_lock(path: &Path) -> bool {
        use std::os::fd::AsRawFd;
        let f = fs::OpenOptions::new().read(true).open(path).unwrap();
        // SAFETY: flock on a descriptor we own.
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    }

    #[test]
    fn net_lock_is_exclusive_and_reusable() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch_dir("lock");
        let path = d.join("net.lock");
        let held = lock_net_setup(&path).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&d), 0o700);
        assert!(!can_lock(&path), "a second session must wait");
        drop(held);
        assert!(can_lock(&path), "released when the file closes");
        // The file stays, and locking it again works.
        let again = lock_net_setup(&path).unwrap();
        assert!(!can_lock(&path));
        drop(again);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn net_lock_waits_for_the_holder() {
        let d = scratch_dir("lock-wait");
        let path = d.join("net.lock");
        let held = lock_net_setup(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        let t = std::thread::spawn(move || {
            let _l = lock_net_setup(&p).unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "second lock taken while the first is held"
        );
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("second lock not taken after release");
        t.join().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn net_lock_refuses_symlinks() {
        let d = scratch_dir("lock-link");
        fs::create_dir_all(&d).unwrap();
        let target = d.join("elsewhere");
        fs::write(&target, b"").unwrap();
        let path = d.join("net.lock");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(lock_net_setup(&path).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn net_lock_lives_in_run_fuuin_and_is_not_swept() {
        assert_eq!(
            Path::new(NET_LOCK).parent(),
            Some(Path::new(super::super::session::SESSION_ROOT))
        );
        // The sweep only removes `<12 hex>.lock` files.
        let name = Path::new(NET_LOCK).file_name().unwrap().to_str().unwrap();
        let id = name.strip_suffix(".lock").unwrap();
        assert!(!(id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit())));
    }

    #[test]
    fn forward_setup_decisions() {
        use ForwardSetup::*;
        assert_eq!(
            forward_setup_action(NetChoice::On, false, false),
            Enable { write_marker: true }
        );
        assert_eq!(
            forward_setup_action(NetChoice::On, false, true),
            Enable {
                write_marker: false
            }
        );
        assert_eq!(forward_setup_action(NetChoice::On, true, false), Leave);
        assert_eq!(forward_setup_action(NetChoice::On, true, true), Leave);
        for on in [false, true] {
            for m in [false, true] {
                assert_eq!(forward_setup_action(NetChoice::Off, on, m), Leave);
            }
        }
    }

    #[test]
    fn forward_teardown_decisions() {
        use ForwardTeardown::*;
        // (marker present, other taps, changed by me) -> action
        let table = [
            ((true, true, true), Keep),
            ((true, true, false), Keep),
            ((false, true, true), Keep),
            ((false, true, false), Keep),
            ((true, false, true), RestoreFromMarker),
            // Overlap: the last session restores even if another changed it.
            ((true, false, false), RestoreFromMarker),
            ((false, false, true), RestoreOff),
            ((false, false, false), Keep),
        ];
        for ((m, o, c), want) in table {
            assert_eq!(forward_teardown_action(m, o, c), want, "{m} {o} {c}");
        }
    }

    #[test]
    fn overlapping_sessions_hand_back_forwarding() {
        // A (On) sees 0, records it; B (Off) starts; A ends first; B ends last.
        let a = forward_setup_action(NetChoice::On, false, false);
        assert_eq!(a, ForwardSetup::Enable { write_marker: true });
        let b = forward_setup_action(NetChoice::Off, true, true);
        assert_eq!(b, ForwardSetup::Leave);
        assert_eq!(
            forward_teardown_action(true, true, true),
            ForwardTeardown::Keep
        );
        assert_eq!(
            forward_teardown_action(true, false, false),
            ForwardTeardown::RestoreFromMarker
        );
    }
}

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
use std::path::Path;
use std::process::Command;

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

/// First IPv4 nameserver in resolv.conf text that is not loopback.
pub(crate) fn parse_nameserver(resolv: &str) -> Option<String> {
    resolv.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        if w.next() != Some("nameserver") {
            return None;
        }
        let ip: std::net::Ipv4Addr = w.next()?.parse().ok()?;
        (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
    })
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

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// Firewall commands (full argv) that set up `choice` for `tap`. Filter
/// rules are inserted at the top of their chain so nothing earlier in it
/// overrides them. `iface` is the host's default interface (used by `On`).
pub(crate) fn rules_for(
    choice: NetChoice,
    tap: &str,
    subnet: &str,
    iface: &str,
) -> Vec<Vec<String>> {
    let w = "-w";
    match choice {
        NetChoice::On => vec![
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
                "iptables", w, "-I", "FORWARD", "-i", tap, "-o", iface, "-j", "ACCEPT",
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
        ],
        NetChoice::Off => ["iptables", "ip6tables"]
            .iter()
            .flat_map(|tool| {
                [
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

/// The commands that remove [`rules_for`]'s rules, in reverse order.
pub(crate) fn rules_cleanup_for(
    choice: NetChoice,
    tap: &str,
    subnet: &str,
    iface: &str,
) -> Vec<Vec<String>> {
    rules_for(choice, tap, subnet, iface)
        .iter()
        .rev()
        .map(|r| to_delete(r))
        .collect()
}

const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";

/// Runs a host networking command with an empty environment.
fn host(argv: &[String]) -> io::Result<()> {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    run_quiet(&mut cmd, &argv.join(" "))
}

fn host_out(argv: &[&str]) -> io::Result<String> {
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
    ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"]
        .iter()
        .find_map(|p| parse_nameserver(&fs::read_to_string(p).ok()?))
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
    /// `ip_forward` was 0 and this session set it to 1.
    restore_forward: bool,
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

    /// Removes the rules (newest first), the tap, and restores
    /// `ip_forward`. Safe to call repeatedly; reports the first failure but
    /// always attempts every step.
    pub fn teardown(&mut self) -> io::Result<()> {
        let mut first_err = None;
        for rule in std::mem::take(&mut self.cleanup) {
            if let Err(e) = host(&rule) {
                first_err.get_or_insert(e);
            }
        }
        if self.tap_created {
            if let Err(e) = host(&argv(&["ip", "link", "del", "dev", &self.tap])) {
                first_err.get_or_insert(e);
            }
            self.tap_created = false;
        }
        if self.restore_forward {
            // Another session may still be forwarding; leave it on for them.
            if !other_taps_exist(&self.tap)
                && let Err(e) = fs::write(IP_FORWARD, "0\n")
            {
                first_err.get_or_insert(e);
            }
            self.restore_forward = false;
        }
        first_err.map_or(Ok(()), Err)
    }

    fn add_rules(&mut self, choice: NetChoice, subnet: &str, iface: &str) -> io::Result<()> {
        let up = rules_for(choice, &self.tap, subnet, iface);
        let mut down = rules_cleanup_for(choice, &self.tap, subnet, iface);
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
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

/// Creates the session's tap (owned by the jailer uid), addresses it, and
/// adds the firewall rules for `choice`. On error everything already done
/// is undone.
pub fn setup_net(session_id: &str, choice: NetChoice) -> io::Result<NetHandle> {
    let backend = iptables_backend()?;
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
        restore_forward: false,
    };
    let (uid, gid) = (JAIL_UID.to_string(), JAIL_GID.to_string());
    host(&argv(&[
        "ip", "tuntap", "add", "dev", &tap, "mode", "tap", "user", &uid, "group", &gid,
    ]))?;
    h.tap_created = true;
    // IPv4 only: no link-local IPv6 path between guest and host.
    fs::write(format!("/proc/sys/net/ipv6/conf/{tap}/disable_ipv6"), "1\n").or_else(|e| {
        if Path::new("/proc/sys/net/ipv6").exists() {
            Err(e)
        } else {
            Ok(())
        }
    })?;
    let subnet = format!("172.16.{octet}.0/30");
    // Rules before the link comes up, so no packet passes unfiltered.
    h.add_rules(choice, &subnet, &iface)?;
    if choice == NetChoice::On && fs::read_to_string(IP_FORWARD)?.trim() == "0" {
        fs::write(IP_FORWARD, "1\n")?;
        h.restore_forward = true;
    }
    let host_addr = format!("172.16.{octet}.1/30");
    host(&argv(&["ip", "addr", "add", &host_addr, "dev", &tap]))?;
    host(&argv(&["ip", "link", "set", "dev", &tap, "up"]))?;
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(parse_nameserver(stub), None);
        let up =
            "nameserver 127.0.0.53\nnameserver ::1\nnameserver 192.168.5.2\nnameserver 8.8.8.8\n";
        assert_eq!(parse_nameserver(up).as_deref(), Some("192.168.5.2"));
        assert_eq!(parse_nameserver("nameserver 1.2.3\n"), None);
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

    fn joined(rules: &[Vec<String>]) -> Vec<String> {
        rules.iter().map(|r| r.join(" ")).collect()
    }

    #[test]
    fn rules_on_masquerade_and_forward() {
        let r = joined(&rules_for(
            NetChoice::On,
            "fc-a1b2c3",
            "172.16.33.0/30",
            "eth0",
        ));
        assert!(
            r.iter().any(|l| l.starts_with("iptables ")
                && l.contains("-t nat -A POSTROUTING -s 172.16.33.0/30 -o eth0")
                && l.ends_with("-j MASQUERADE")),
            "{r:#?}"
        );
        assert!(
            r.iter()
                .any(|l| l.contains(" FORWARD -i fc-a1b2c3 -o eth0 ") && l.ends_with("-j ACCEPT")),
            "{r:#?}"
        );
        assert!(
            r.iter()
                .any(|l| l.contains(" FORWARD -i eth0 -o fc-a1b2c3 ")
                    && l.contains("RELATED,ESTABLISHED")
                    && l.ends_with("-j ACCEPT")),
            "{r:#?}"
        );
        assert!(!r.iter().any(|l| l.contains("DROP")), "{r:#?}");
    }

    #[test]
    fn rules_off_drop_everything() {
        let r = joined(&rules_for(
            NetChoice::Off,
            "fc-a1b2c3",
            "172.16.33.0/30",
            "eth0",
        ));
        assert!(
            !r.iter()
                .any(|l| l.contains("MASQUERADE") || l.contains("ACCEPT"))
        );
        for tool in ["iptables", "ip6tables"] {
            for spec in [
                " FORWARD -i fc-a1b2c3 ",
                " FORWARD -o fc-a1b2c3 ",
                " INPUT -i fc-a1b2c3 ",
            ] {
                assert!(
                    r.iter().any(|l| l.starts_with(&format!("{tool} "))
                        && l.contains(spec)
                        && l.ends_with("-j DROP")),
                    "{tool}{spec}missing: {r:#?}"
                );
            }
        }
        // The drops go to the top of the chain so nothing earlier accepts.
        assert!(r.iter().all(|l| l.contains(" -I ")), "{r:#?}");
    }

    #[test]
    fn cleanup_mirrors_setup() {
        for choice in [NetChoice::On, NetChoice::Off] {
            let up = rules_for(choice, "fc-a1b2c3", "172.16.33.0/30", "eth0");
            let mut down = rules_cleanup_for(choice, "fc-a1b2c3", "172.16.33.0/30", "eth0");
            assert_eq!(up.len(), down.len());
            down.reverse();
            for (u, d) in up.iter().zip(&down) {
                let flip: Vec<String> = u
                    .iter()
                    .map(|a| match a.as_str() {
                        "-A" | "-I" => "-D".to_string(),
                        _ => a.clone(),
                    })
                    .collect();
                assert_eq!(&flip, d);
            }
        }
    }

    #[test]
    fn every_rule_waits_for_the_xtables_lock() {
        for choice in [NetChoice::On, NetChoice::Off] {
            for r in rules_for(choice, "fc-a1b2c3", "172.16.33.0/30", "eth0") {
                assert_eq!(r[1], "-w", "{r:?}");
            }
        }
    }
}

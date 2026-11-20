//! Plausible console user names and hostnames for the sandbox guest.
//!
//! Names come from built-in lists of server-style accounts and common first
//! names. Anything that hints at analysis or virtualisation is blocklisted;
//! the lists are filtered through the blocklist at draw time as well, so a
//! careless edit to a list can never leak a forbidden name into a guest.

use std::fs::File;
use std::io::Read;

/// Console user candidates: server-style accounts and common first names.
const USERS: &[&str] = &[
    "ubuntu", "deploy", "devops", "ops", "web", "app", "www", "backup", "git", "jenkins", "john",
    "mike", "sarah", "david", "anna", "maria", "alex", "chris", "kevin", "laura", "peter", "james",
    "emma", "daniel", "sophie", "tom", "nina", "omar", "lucas", "paul",
];

/// Hostname role prefixes; a number is appended (`web-02`, `db-7`).
const HOST_ROLES: &[&str] = &[
    "web", "app", "db", "srv", "api", "cache", "mail", "proxy", "node", "worker", "build", "files",
    "edge", "mon", "logs", "backend", "gateway", "storage",
];

/// Exact names that must never be used.
const BLOCK_EXACT: &[&str] = &[
    "vm", "lab", "guest", "user", "root", "demo", "dev", "tmp", "temp", "box", "kvm", "qemu",
];

/// Substrings that must never appear in a name.
const BLOCK_CONTAINS: &[&str] = &[
    "fuuin",
    "sandbox",
    "malware",
    "analy",
    "test",
    "virus",
    "sample",
    "cuckoo",
    "honey",
    "vbox",
    "virtualbox",
    "vmware",
    "firecracker",
    "debug",
    "infected",
    "triage",
    "detonat",
    "forensic",
];

/// True when `name` is one the guest must never carry.
pub fn is_blocklisted(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    BLOCK_EXACT.contains(&n.as_str()) || BLOCK_CONTAINS.iter().any(|b| n.contains(b))
}

fn pick<'a>(list: &[&'a str]) -> &'a str {
    let allowed: Vec<&str> = list
        .iter()
        .copied()
        .filter(|n| !is_blocklisted(n))
        .collect();
    assert!(
        !allowed.is_empty(),
        "built-in name list is entirely blocklisted"
    );
    allowed[(random_u64() % allowed.len() as u64) as usize]
}

/// A random console user name from the built-in list.
pub fn random_user() -> String {
    pick(USERS).to_string()
}

/// A random hostname of the form `<role>-<n>` (`web-02`, `db-7`).
pub fn random_hostname() -> String {
    let r = random_u64();
    let n = 1 + (r % 24);
    let role = pick(HOST_ROLES);
    // Mix `web-02` and `web-2` styles.
    if (r >> 32) & 1 == 0 {
        format!("{role}-{n:02}")
    } else {
        format!("{role}-{n}")
    }
}

/// Uniform-enough random `u64` from the kernel CSPRNG.
pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("/dev/urandom must be readable");
    u64::from_le_bytes(b)
}

/// `n` random lowercase hex characters from the kernel CSPRNG.
pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n.div_ceil(2)];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("/dev/urandom must be readable");
    let mut s: String = b.iter().map(|x| format!("{x:02x}")).collect();
    s.truncate(n);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_catches_forbidden_names() {
        for n in [
            "analyst",
            "sandbox",
            "malware",
            "test",
            "vm",
            "fuuin",
            "Fuuin-1",
            "tester",
            "sandbox-01",
            "cuckoo",
        ] {
            assert!(is_blocklisted(n), "{n} must be blocklisted");
        }
        for n in ["ubuntu", "web-02", "sarah", "db-7"] {
            assert!(!is_blocklisted(n), "{n} must be allowed");
        }
    }

    #[test]
    fn random_user_never_blocklisted() {
        for _ in 0..2000 {
            let u = random_user();
            assert!(!is_blocklisted(&u), "drew blocklisted user {u}");
            assert!(USERS.contains(&u.as_str()));
        }
    }

    #[test]
    fn random_hostname_shape_and_blocklist() {
        for _ in 0..2000 {
            let h = random_hostname();
            assert!(!is_blocklisted(&h), "drew blocklisted hostname {h}");
            let (role, num) = h.split_once('-').expect("has a dash");
            assert!(
                !role.is_empty() && role.bytes().all(|c| c.is_ascii_lowercase()),
                "{h}"
            );
            assert!(
                (1..=2).contains(&num.len()) && num.bytes().all(|c| c.is_ascii_digit()),
                "{h}"
            );
        }
    }

    #[test]
    fn random_hex_length_and_alphabet() {
        let h = random_hex(12);
        assert_eq!(h.len(), 12);
        assert!(
            h.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(random_hex(32), random_hex(32));
    }
}

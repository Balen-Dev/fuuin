//! Offline reading of the session's packet capture: DNS queries and
//! per-destination flow summaries, for `dns.json` and `connections.json`.

use crate::ui::report::sanitize;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DnsRecord {
    pub t: f64,
    pub name: String,
    #[serde(rename = "type")]
    pub qtype: String,
    pub status: DnsStatus,
    pub rcode: u8,
    pub answers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsStatus {
    Answered,
    NoAnswer,
    Refused,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Connection {
    pub proto: String,
    pub dst: String,
    pub port: u16,
    pub first: f64,
    pub last: f64,
    pub packets: u64,
    pub bytes: u64,
    pub replied: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PcapSummary {
    pub queries: Vec<DnsRecord>,
    pub connections: Vec<Connection>,
    /// Why some captured packets were never read (the ring wrapped past
    /// what the head capture kept); `None` when every packet was read.
    pub lost: Option<String>,
}

/// Parses one capture file. See [`PcapParser`] for several rotated files.
pub fn parse_pcap(bytes: &[u8], guest_addr: &str) -> PcapSummary {
    let mut p = PcapParser::new(guest_addr);
    p.feed(bytes);
    p.finish()
}

/// `{"queries":[…]}`, pretty-printed, names and answers sanitised.
pub fn dns_json(s: &PcapSummary) -> String {
    let queries: Vec<DnsRecord> = s
        .queries
        .iter()
        .map(|q| DnsRecord {
            name: sanitize(&q.name),
            qtype: sanitize(&q.qtype),
            answers: q.answers.iter().map(|a| sanitize(a)).collect(),
            ..q.clone()
        })
        .collect();
    pretty(&with_completeness(
        serde_json::json!({ "queries": queries }),
        s,
    ))
}

/// `complete` (and, when false, `lost`): whether every packet the guest
/// sent was read. A guest can flood the ring until its first packets are
/// overwritten, so an empty list only means "nothing" when this is true.
fn with_completeness(mut v: serde_json::Value, s: &PcapSummary) -> serde_json::Value {
    v["complete"] = serde_json::Value::Bool(s.lost.is_none());
    if let Some(why) = &s.lost {
        v["lost"] = serde_json::Value::String(sanitize(why));
    }
    v
}

/// `{"connections":[…]}`, pretty-printed, addresses sanitised.
pub fn connections_json(s: &PcapSummary) -> String {
    let connections: Vec<Connection> = s
        .connections
        .iter()
        .map(|c| Connection {
            proto: sanitize(&c.proto),
            dst: sanitize(&c.dst),
            ..c.clone()
        })
        .collect();
    pretty(&with_completeness(
        serde_json::json!({ "connections": connections }),
        s,
    ))
}

fn pretty(v: &serde_json::Value) -> String {
    // Serialising a `Value` of strings, numbers and booleans cannot fail.
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.push('\n');
    s
}

/// Accumulates one summary over consecutive capture files (the `-C`
/// rotations, in order); times are from the first packet of the first file.
pub struct PcapParser {
    guest: Option<Ipv4Addr>,
    base_us: Option<i64>,
    queries: Vec<DnsRecord>,
    /// Unanswered queries by (transaction id, lowercase name).
    pending: HashMap<(u16, String), usize>,
    connections: Vec<Connection>,
    flows: HashMap<(&'static str, Ipv4Addr, u16), usize>,
}

impl PcapParser {
    pub fn new(guest_addr: &str) -> PcapParser {
        PcapParser {
            guest: guest_addr.split('/').next().and_then(|a| a.parse().ok()),
            base_us: None,
            queries: Vec::new(),
            pending: HashMap::new(),
            connections: Vec::new(),
            flows: HashMap::new(),
        }
    }

    /// Reads one file; stops at the first truncated or oversized record.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.feed_before(bytes, None);
    }

    /// [`PcapParser::feed`], but only packets captured before `before_us`
    /// (unix microseconds), if given.
    pub fn feed_before(&mut self, bytes: &[u8], before_us: Option<i64>) {
        records(bytes, |ts, data| {
            if before_us.is_some_and(|b| ts >= b) {
                return false;
            }
            let base = *self.base_us.get_or_insert(ts);
            self.frame((ts - base) as f64 / 1e6, data);
            true
        });
    }
}

/// First and last packet time (unix microseconds) and the packet count of
/// one capture file; `None` for a file with no packet.
pub fn packet_span(bytes: &[u8]) -> Option<(i64, i64, u64)> {
    let mut span: Option<(i64, i64, u64)> = None;
    records(bytes, |ts, _| {
        span = Some(match span {
            None => (ts, ts, 1),
            Some((first, _, n)) => (first, ts, n + 1),
        });
        true
    });
    span
}

/// Calls `each(time_us, frame)` for every record of a pcap file, in order,
/// until it returns false; stops at the first truncated or oversized
/// record, or at once for a file that is not Ethernet pcap.
fn records(bytes: &[u8], mut each: impl FnMut(i64, &[u8]) -> bool) {
    {
        let Some(magic) = bytes.get(..4) else { return };
        let (big, nanos) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
            _ => return,
        };
        let u32_at = |at: usize| -> Option<u32> {
            let b: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
            Some(if big {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            })
        };
        if u32_at(20) != Some(LINKTYPE_ETHERNET) {
            return;
        }
        let mut at = 24;
        while let (Some(sec), Some(frac), Some(incl)) = (u32_at(at), u32_at(at + 4), u32_at(at + 8))
        {
            let Some(data) = (incl as usize)
                .checked_add(at + 16)
                .and_then(|end| bytes.get(at + 16..end))
            else {
                return;
            };
            let frac_us = if nanos { frac / 1000 } else { frac };
            let ts = i64::from(sec) * 1_000_000 + i64::from(frac_us);
            if !each(ts, data) {
                return;
            }
            at += 16 + data.len();
        }
    }
}

impl PcapParser {
    pub fn finish(self) -> PcapSummary {
        let mut connections = self.connections;
        connections.sort_by(|a, b| a.first.total_cmp(&b.first));
        PcapSummary {
            queries: self.queries,
            connections,
            lost: None,
        }
    }

    fn frame(&mut self, t: f64, f: &[u8]) {
        if f.get(12..14) != Some(&[0x08, 0x00]) {
            return;
        }
        let Some(ip) = f.get(14..) else { return };
        let (Some(&vihl), Some(len), Some(&proto), Some(src), Some(dst)) =
            (ip.first(), be16(ip, 2), ip.get(9), ip4(ip, 12), ip4(ip, 16))
        else {
            return;
        };
        let hl = usize::from(vihl & 0x0f) * 4;
        if vihl >> 4 != 4 || hl < 20 || usize::from(len) < hl {
            return;
        }
        // The length field is the guest's claim; count what was captured.
        let ip_end = usize::from(len).min(ip.len());
        let Some(body) = ip.get(hl..ip_end) else {
            return;
        };
        let first_fragment = be16(ip, 6).is_some_and(|ff| ff & 0x1fff == 0);
        let pname = match proto {
            1 => "icmp",
            6 => "tcp",
            17 => "udp",
            _ => "other",
        };
        let ports = if first_fragment && matches!(proto, 6 | 17) {
            be16(body, 0).zip(be16(body, 2))
        } else {
            None
        };
        self.flow(t, pname, src, dst, ports, ip_end as u64);
        let Some((sport, dport)) = ports else { return };
        if sport != 53 && dport != 53 {
            return;
        }
        let msg = match proto {
            17 => body.get(8..),
            _ => body
                .get(12)
                .map(|&off| usize::from(off >> 4) * 4)
                .filter(|&doff| doff >= 20)
                .and_then(|doff| body.get(doff..))
                .and_then(|seg| {
                    let n = usize::from(be16(seg, 0)?);
                    (n > 0 && seg.len() == n + 2).then(|| &seg[2..])
                }),
        };
        if let Some(m) = msg {
            self.dns(t, m);
        }
    }

    fn flow(
        &mut self,
        t: f64,
        proto: &'static str,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ports: Option<(u16, u16)>,
        len: u64,
    ) {
        let Some(guest) = self.guest else { return };
        if src == guest {
            let port = ports.map_or(0, |(_, d)| d);
            let i = *self.flows.entry((proto, dst, port)).or_insert_with(|| {
                self.connections.push(Connection {
                    proto: proto.to_string(),
                    dst: dst.to_string(),
                    port,
                    first: t,
                    last: t,
                    packets: 0,
                    bytes: 0,
                    replied: false,
                });
                self.connections.len() - 1
            });
            let c = &mut self.connections[i];
            c.last = t;
            c.packets += 1;
            c.bytes += len;
        } else if dst == guest {
            let port = ports.map_or(0, |(s, _)| s);
            if let Some(&i) = self.flows.get(&(proto, src, port)) {
                self.connections[i].replied = true;
            }
        }
    }

    fn dns(&mut self, t: f64, m: &[u8]) {
        let Some(msg) = parse_message(m) else { return };
        let key = (msg.id, msg.name.to_ascii_lowercase());
        if !msg.response {
            if !self.pending.contains_key(&key) {
                self.queries.push(DnsRecord {
                    t,
                    name: msg.name,
                    qtype: type_name(msg.qtype),
                    status: DnsStatus::NoAnswer,
                    rcode: 0,
                    answers: Vec::new(),
                });
                self.pending.insert(key, self.queries.len() - 1);
            }
            return;
        }
        let Some(i) = self.pending.remove(&key) else {
            return;
        };
        let q = &mut self.queries[i];
        q.rcode = msg.rcode;
        q.status = match msg.rcode {
            0 => DnsStatus::Answered,
            5 => DnsStatus::Refused,
            _ => DnsStatus::Error,
        };
        q.answers = msg.answers;
    }
}

const LINKTYPE_ETHERNET: u32 = 1;
/// Longest name kept, in presentation bytes.
const MAX_NAME: usize = 255;
/// Most compression pointers followed in one name; real names need a few.
const MAX_HOPS: usize = 64;

struct Message {
    id: u16,
    response: bool,
    rcode: u8,
    name: String,
    qtype: u16,
    answers: Vec<String>,
}

/// One DNS message: the first question and the answer section. Any length
/// that runs past the message, or a bad name, rejects the whole message.
fn parse_message(m: &[u8]) -> Option<Message> {
    let id = be16(m, 0)?;
    let flags = be16(m, 2)?;
    let qd = be16(m, 4)?;
    let an = be16(m, 6)?;
    if qd == 0 {
        return None;
    }
    let mut at = 12;
    let mut first = None;
    for _ in 0..qd {
        let (name, next) = read_name(m, at)?;
        let qtype = be16(m, next)?;
        be16(m, next + 2)?;
        at = next + 4;
        first.get_or_insert((name, qtype));
    }
    let (name, qtype) = first?;
    let mut answers = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(m, at)?;
        let rtype = be16(m, next)?;
        let rdlen = usize::from(be16(m, next + 8)?);
        let start = next + 10;
        let rdata = m.get(start..start.checked_add(rdlen)?)?;
        answers.push(match (rtype, rdata.len()) {
            (1, 4) => Ipv4Addr::from(<[u8; 4]>::try_from(rdata).ok()?).to_string(),
            (28, 16) => Ipv6Addr::from(<[u8; 16]>::try_from(rdata).ok()?).to_string(),
            (5, _) => format!("CNAME {}", read_name(m, start)?.0),
            (t, _) => type_name(t),
        });
        at = start + rdlen;
    }
    Some(Message {
        id,
        response: flags & 0x8000 != 0,
        rcode: (flags & 0x000f) as u8,
        name,
        qtype,
        answers,
    })
}

/// Decodes the name at `at`; returns it and the offset just past it in the
/// original stream. Every compression pointer must point strictly before
/// the one that came before it, so a loop (or a forward jump) aborts, and
/// more than [`MAX_HOPS`] pointers abort too (bounded work per name).
fn read_name(m: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut len = 0usize;
    let mut end = None;
    let mut limit = at;
    let mut hops = 0usize;
    loop {
        let b = *m.get(at)?;
        match b & 0xc0 {
            0x00 if b == 0 => break,
            0x00 => {
                let n = usize::from(b);
                let label = m.get(at + 1..at + 1 + n)?;
                len += n + 1;
                if len > MAX_NAME {
                    return None;
                }
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + n;
            }
            0xc0 => {
                let ptr = usize::from(be16(m, at)? & 0x3fff);
                hops += 1;
                if ptr >= limit || hops > MAX_HOPS {
                    return None;
                }
                end.get_or_insert(at + 2);
                limit = ptr;
                at = ptr;
            }
            _ => return None,
        }
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };
    Some((name, end.unwrap_or(at + 1)))
}

fn type_name(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => return format!("TYPE{t}"),
    }
    .to_string()
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn ip4(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    let a: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(Ipv4Addr::from(a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    const GUEST: [u8; 4] = [172, 16, 33, 2];
    const RESOLVER: [u8; 4] = [8, 8, 8, 8];

    /// A classic pcap file (microsecond timestamps, Ethernet).
    fn pcap(records: &[(f64, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        for (t, frame) in records {
            let us = (t * 1e6).round() as u64 + 1_700_000_000_000_000;
            out.extend_from_slice(&((us / 1_000_000) as u32).to_le_bytes());
            out.extend_from_slice(&((us % 1_000_000) as u32).to_le_bytes());
            out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            out.extend_from_slice(frame);
        }
        out
    }

    /// Ethernet + IPv4 around `payload` with IP protocol `proto`.
    fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.push(0x45);
        f.push(0);
        f.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        f.extend_from_slice(&[0, 1, 0x40, 0, 64, proto, 0, 0]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(payload);
        f
    }

    fn udp_dns(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend_from_slice(&sport.to_be_bytes());
        u.extend_from_slice(&dport.to_be_bytes());
        u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(payload);
        ipv4(src, dst, 17, &u)
    }

    fn tcp_syn(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
        t.extend_from_slice(&[0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        ipv4(src, dst, 6, &t)
    }

    fn qname(name: &str) -> Vec<u8> {
        let mut q = Vec::new();
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q
    }

    fn dns_query(id: u16, name: &str) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(&qname(name));
        m.extend_from_slice(&[0, 1, 0, 1]);
        m
    }

    /// A response with `answers` A records, each named by a compression
    /// pointer to the question (offset 12).
    fn dns_response(id: u16, name: &str, rcode: u8, answers: &[[u8; 4]]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1, 0, answers.len() as u8, 0, 0, 0, 0]);
        m.extend_from_slice(&qname(name));
        m.extend_from_slice(&[0, 1, 0, 1]);
        for a in answers {
            m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4]);
            m.extend_from_slice(a);
        }
        m
    }

    fn example_file() -> Vec<u8> {
        pcap(&[
            (
                0.0,
                udp_dns(
                    GUEST,
                    RESOLVER,
                    40000,
                    53,
                    &dns_query(0x1234, "example.com"),
                ),
            ),
            (
                0.05,
                udp_dns(
                    RESOLVER,
                    GUEST,
                    53,
                    40000,
                    &dns_response(0x1234, "example.com", 0, &[[93, 184, 216, 34]]),
                ),
            ),
        ])
    }

    #[test]
    fn parses_query_and_answer() {
        let s = parse_pcap(&example_file(), "172.16.33.2");
        assert_eq!(s.queries.len(), 1);
        let q = &s.queries[0];
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, "A");
        assert_eq!(q.status, DnsStatus::Answered);
        assert_eq!(q.rcode, 0);
        assert_eq!(q.answers, vec!["93.184.216.34".to_string()]);
        assert_eq!(q.t, 0.0);
        let v: serde_json::Value = serde_json::from_str(&dns_json(&s)).unwrap();
        assert_eq!(v["queries"][0]["type"], "A");
        assert_eq!(v["queries"][0]["status"], "answered");
        assert_eq!(v["queries"][0]["answers"][0], "93.184.216.34");
    }

    #[test]
    fn connections_summarise_flows() {
        let q = dns_query(1, "example.com");
        let file = pcap(&[
            (0.0, udp_dns(GUEST, RESOLVER, 40000, 53, &q)),
            (0.5, tcp_syn(GUEST, [1, 2, 3, 4], 50000, 443)),
            (1.0, udp_dns(GUEST, RESOLVER, 40000, 53, &q)),
            (
                1.1,
                udp_dns(
                    RESOLVER,
                    GUEST,
                    53,
                    40000,
                    &dns_response(1, "example.com", 0, &[[1, 1, 1, 1]]),
                ),
            ),
        ]);
        let s = parse_pcap(&file, "172.16.33.2");
        assert_eq!(s.connections.len(), 2);
        let d = &s.connections[0];
        assert_eq!(
            (d.proto.as_str(), d.dst.as_str(), d.port),
            ("udp", "8.8.8.8", 53)
        );
        assert_eq!(d.packets, 2);
        assert!(d.replied);
        assert_eq!(d.first, 0.0);
        assert!((d.last - 1.0).abs() < 1e-9);
        assert!(d.bytes > 0);
        let w = &s.connections[1];
        assert_eq!(
            (w.proto.as_str(), w.dst.as_str(), w.port),
            ("tcp", "1.2.3.4", 443)
        );
        assert_eq!(w.packets, 1);
        assert!(!w.replied);
        assert!(s.connections[0].first <= s.connections[1].first);
        let v: serde_json::Value = serde_json::from_str(&connections_json(&s)).unwrap();
        assert_eq!(v["connections"][1]["dst"], "1.2.3.4");
        assert_eq!(v["connections"][0]["replied"], true);
    }

    #[test]
    fn unanswered_and_refused() {
        let file = pcap(&[
            (
                0.0,
                udp_dns(GUEST, RESOLVER, 40000, 53, &dns_query(7, "lost.test")),
            ),
            (
                0.1,
                udp_dns(GUEST, RESOLVER, 40001, 53, &dns_query(8, "no.test")),
            ),
            (
                0.2,
                udp_dns(
                    RESOLVER,
                    GUEST,
                    53,
                    40001,
                    &dns_response(8, "no.test", 5, &[]),
                ),
            ),
            (
                0.3,
                udp_dns(GUEST, RESOLVER, 40002, 53, &dns_query(9, "bad.test")),
            ),
            (
                0.4,
                udp_dns(
                    RESOLVER,
                    GUEST,
                    53,
                    40002,
                    &dns_response(9, "bad.test", 2, &[]),
                ),
            ),
        ]);
        let s = parse_pcap(&file, "172.16.33.2");
        assert_eq!(s.queries.len(), 3);
        assert_eq!(s.queries[0].status, DnsStatus::NoAnswer);
        assert!(s.queries[0].answers.is_empty());
        assert_eq!(s.queries[1].status, DnsStatus::Refused);
        assert_eq!(s.queries[1].rcode, 5);
        assert_eq!(s.queries[2].status, DnsStatus::Error);
        assert_eq!(s.queries[2].rcode, 2);
    }

    #[test]
    fn parser_survives_garbage() {
        let start = Instant::now();
        let valid = example_file();
        for cut in 0..=valid.len() {
            let _ = parse_pcap(&valid[..cut], "172.16.33.2");
        }
        // A record header claiming 10 MB of data that is not there.
        let mut huge = pcap(&[]);
        huge.extend_from_slice(&[0; 8]);
        huge.extend_from_slice(&10_000_000u32.to_le_bytes());
        huge.extend_from_slice(&10_000_000u32.to_le_bytes());
        huge.extend_from_slice(&[0xab; 64]);
        let s = parse_pcap(&huge, "172.16.33.2");
        assert!(s.queries.is_empty());
        // A question name that is a compression pointer to itself.
        let mut m = Vec::new();
        m.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        let looped = pcap(&[(0.0, udp_dns(GUEST, RESOLVER, 40000, 53, &m))]);
        let s = parse_pcap(&looped, "172.16.33.2");
        assert!(s.queries.is_empty());
        // Swapped-magic header alone, and random-ish bytes.
        let _ = parse_pcap(&0xd4c3_b2a1u32.to_le_bytes(), "172.16.33.2");
        let noise: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let _ = parse_pcap(&noise, "172.16.33.2");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn big_endian_file_parses() {
        let le = example_file();
        let mut be = Vec::new();
        be.extend_from_slice(&0xa1b2_c3d4u32.to_be_bytes());
        be.extend_from_slice(&2u16.to_be_bytes());
        be.extend_from_slice(&4u16.to_be_bytes());
        be.extend_from_slice(&[0; 8]);
        be.extend_from_slice(&65535u32.to_be_bytes());
        be.extend_from_slice(&1u32.to_be_bytes());
        let mut at = 24;
        while at + 16 <= le.len() {
            for i in 0..4 {
                let w = u32::from_le_bytes(le[at + 4 * i..at + 4 * i + 4].try_into().unwrap());
                be.extend_from_slice(&w.to_be_bytes());
            }
            let n = u32::from_le_bytes(le[at + 8..at + 12].try_into().unwrap()) as usize;
            be.extend_from_slice(&le[at + 16..at + 16 + n]);
            at += 16 + n;
        }
        let s = parse_pcap(&be, "172.16.33.2");
        assert_eq!(s.queries.len(), 1);
        assert_eq!(s.queries[0].status, DnsStatus::Answered);
    }

    #[test]
    fn bytes_count_captured_size_not_claimed_length() {
        let mut frame = udp_dns(GUEST, RESOLVER, 40000, 53, &dns_query(1, "example.com"));
        let captured_ip = (frame.len() - 14) as u64;
        frame[16..18].copy_from_slice(&65535u16.to_be_bytes());
        let s = parse_pcap(&pcap(&[(0.0, frame)]), "172.16.33.2");
        assert_eq!(s.connections.len(), 1);
        assert_eq!(s.connections[0].bytes, captured_ip);
    }

    #[test]
    fn long_pointer_chain_is_rejected_quickly() {
        // qd=2. The first question's name is four 62-byte labels whose
        // bytes are a chain of 124 compression pointers, each to the one
        // before; the first points at header byte 6 (a zero, the root).
        // The second question is a pointer to the last link: 125 hops.
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 2, 0, 0, 0, 0, 0, 0];
        let mut prev = 6u16;
        for _ in 0..4 {
            m.extend([62u8]); // label length
            for _ in 0..31 {
                let here = m.len() as u16;
                m.extend_from_slice(&(0xc000 | prev).to_be_bytes());
                prev = here;
            }
        }
        m.push(0);
        m.extend_from_slice(&[0, 1, 0, 1]);
        m.extend_from_slice(&(0xc000 | prev).to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, 1]);
        let start = Instant::now();
        let s = parse_pcap(
            &pcap(&[(0.0, udp_dns(GUEST, RESOLVER, 40000, 53, &m))]),
            "172.16.33.2",
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        // Too many hops rejects the whole message: no record.
        assert!(s.queries.is_empty());
    }

    #[test]
    fn json_sanitizes_names() {
        let file = pcap(&[(
            0.0,
            udp_dns(
                GUEST,
                RESOLVER,
                40000,
                53,
                &dns_query(3, "\x1b[31mevil.test"),
            ),
        )]);
        let s = parse_pcap(&file, "172.16.33.2");
        assert_eq!(s.queries.len(), 1);
        let out = dns_json(&s);
        assert!(!out.contains('\x1b'));
        assert!(!out.contains("\\u001b"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["queries"][0]["name"]
                .as_str()
                .unwrap()
                .ends_with("evil.test")
        );
    }

    /// The head capture keeps a lookup the flooded ring lost: fed only up
    /// to the ring's oldest packet, it adds the lookup without counting
    /// the overlap twice.
    #[test]
    fn head_packets_before_the_ring_are_fed_once() {
        let early = udp_dns(GUEST, RESOLVER, 40000, 53, &dns_query(7, "c2.example"));
        let syn = tcp_syn(GUEST, [1, 2, 3, 4], 40001, 443);
        let head = pcap(&[(0.0, early), (5.0, syn.clone())]);
        let ring = pcap(&[(5.0, syn.clone()), (6.0, syn)]);
        let (first, last, n) = packet_span(&ring).unwrap();
        assert_eq!((last - first, n), (1_000_000, 2));
        assert_eq!(packet_span(&pcap(&[])), None);

        let mut p = PcapParser::new("172.16.33.2");
        p.feed_before(&head, Some(first));
        p.feed(&ring);
        let s = p.finish();
        assert_eq!(s.queries.len(), 1);
        assert_eq!(s.queries[0].name, "c2.example");
        let c = s.connections.iter().find(|c| c.port == 443).unwrap();
        assert_eq!(c.packets, 2, "the SYN at 5.0 is read once");
    }

    #[test]
    fn json_says_whether_every_packet_was_read() {
        let mut s = parse_pcap(&example_file(), "172.16.33.2");
        let v: serde_json::Value = serde_json::from_str(&dns_json(&s)).unwrap();
        assert_eq!(v["complete"], true);
        assert!(v.get("lost").is_none());
        s.lost = Some("the capture ring wrapped".to_string());
        for body in [dns_json(&s), connections_json(&s)] {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["complete"], false);
            assert_eq!(v["lost"], "the capture ring wrapped");
        }
    }
}

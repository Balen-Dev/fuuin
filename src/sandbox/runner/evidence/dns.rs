//! Offline reading of the session's packet capture: DNS queries and
//! per-destination flow summaries, for `dns.json` and `connections.json`.
//!
//! The guest controls what is in the capture, so everything kept here is
//! capped: the ring holds up to 2 GiB of frames, and one record per distinct
//! query or destination would otherwise grow the root runner's memory far
//! past that (tens of GB) and get it killed before the session ends cleanly.

use crate::ui::report::sanitize;
use serde::{Serialize, Serializer};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Most DNS queries recorded; later new queries are only counted.
pub const MAX_QUERIES: usize = 100_000;
/// Most distinct flows recorded; packets of later new flows are only
/// counted.
pub const MAX_CONNECTIONS: usize = 100_000;
/// Most answers kept per query, and the most answer text in bytes, so one
/// record stays small whatever the response claims.
const MAX_ANSWERS: usize = 16;
const MAX_ANSWER_BYTES: usize = 1024;
/// Largest capture record read. tcpdump's own snaplen ceiling is 262144,
/// so anything longer is a damaged file; stopping there bounds the buffer.
const MAX_RECORD: usize = 262_144;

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
    /// Source address of packets the guest sent from an address that is
    /// not its own (a raw socket or an added alias). Such packets bypass the
    /// guest's NAT rule; they are kept so they still count as outbound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spoofed_src: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PcapSummary {
    pub queries: Vec<DnsRecord>,
    pub connections: Vec<Connection>,
    /// Why some captured packets were never read or recorded (the ring
    /// wrapped past what the head capture kept, or a cap was reached);
    /// `None` when every packet was read.
    pub lost: Option<String>,
    /// New queries seen after [`MAX_QUERIES`] were recorded.
    pub queries_dropped: u64,
    /// Answers left off records past [`MAX_ANSWERS`] or [`MAX_ANSWER_BYTES`].
    pub answers_dropped: u64,
    /// Packets of new flows seen after [`MAX_CONNECTIONS`] were recorded.
    pub packets_dropped: u64,
}

/// Parses one capture file. See [`PcapParser`] for several rotated files.
pub fn parse_pcap(bytes: &[u8], guest_addr: &str) -> PcapSummary {
    let mut p = PcapParser::new(guest_addr);
    p.feed(bytes);
    p.finish()
}

/// Records serialised one at a time with their text sanitised, so writing
/// a file never holds a second copy of every record.
struct Sanitized<'a, T>(&'a [T]);

impl Serialize for Sanitized<'_, DnsRecord> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|q| DnsRecord {
            name: sanitize(&q.name),
            qtype: sanitize(&q.qtype),
            answers: q.answers.iter().map(|a| sanitize(a)).collect(),
            ..q.clone()
        }))
    }
}

impl Serialize for Sanitized<'_, Connection> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|c| Connection {
            proto: sanitize(&c.proto),
            dst: sanitize(&c.dst),
            spoofed_src: c.spoofed_src.as_deref().map(sanitize),
            ..c.clone()
        }))
    }
}

/// `dns.json`. `complete` (and, when false, `lost`) says whether every
/// packet the guest sent was read and recorded: a guest can flood the ring
/// until its first packets are overwritten, or flood past the caps, so an
/// empty list only means "nothing" when it is true.
#[derive(Serialize)]
struct DnsFile<'a> {
    queries: Sanitized<'a, DnsRecord>,
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    lost: Option<String>,
    queries_dropped: u64,
    answers_dropped: u64,
}

/// `connections.json`; `complete` and `lost` as in [`DnsFile`].
#[derive(Serialize)]
struct ConnectionsFile<'a> {
    connections: Sanitized<'a, Connection>,
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    lost: Option<String>,
    packets_dropped: u64,
}

/// Writes `dns.json` to `w`: pretty-printed, names and answers sanitised.
pub fn write_dns_json(s: &PcapSummary, w: impl Write) -> io::Result<()> {
    write_pretty(
        w,
        &DnsFile {
            queries: Sanitized(&s.queries),
            complete: s.lost.is_none(),
            lost: s.lost.as_deref().map(sanitize),
            queries_dropped: s.queries_dropped,
            answers_dropped: s.answers_dropped,
        },
    )
}

/// Writes `connections.json` to `w`: pretty-printed, addresses sanitised.
pub fn write_connections_json(s: &PcapSummary, w: impl Write) -> io::Result<()> {
    write_pretty(
        w,
        &ConnectionsFile {
            connections: Sanitized(&s.connections),
            complete: s.lost.is_none(),
            lost: s.lost.as_deref().map(sanitize),
            packets_dropped: s.packets_dropped,
        },
    )
}

/// [`write_dns_json`] into a string.
pub fn dns_json(s: &PcapSummary) -> String {
    to_string(|w| write_dns_json(s, w))
}

/// [`write_connections_json`] into a string.
pub fn connections_json(s: &PcapSummary) -> String {
    to_string(|w| write_connections_json(s, w))
}

fn to_string(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> String {
    let mut out = Vec::new();
    // Writing strings, numbers and booleans into a Vec cannot fail, and
    // serde_json writes UTF-8 only.
    let _ = write(&mut out);
    String::from_utf8(out).unwrap_or_default()
}

fn write_pretty(mut w: impl Write, v: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut w, v).map_err(io::Error::other)?;
    w.write_all(b"\n")?;
    w.flush()
}

/// Accumulates one summary over consecutive capture files (the `-C`
/// rotations, in order); times are from the first packet of the first file.
pub struct PcapParser {
    guest: Option<Ipv4Addr>,
    /// The guest's subnet as (network, mask). Its other addresses are the
    /// host end of the tap, the network and the broadcast address: the host
    /// itself sends from them (multicast, for one), and Linux drops a
    /// forwarded packet with any of them as its source, so they are never
    /// counted as spoofed.
    subnet: Option<(u32, u32)>,
    base_us: Option<i64>,
    queries: Vec<DnsRecord>,
    /// Unanswered queries by (transaction id, lowercase name). Never larger
    /// than `queries`, which is capped.
    pending: HashMap<(u16, String), usize>,
    connections: Vec<Connection>,
    /// Flow index by (protocol, source, destination, destination port).
    flows: HashMap<(&'static str, Ipv4Addr, Ipv4Addr, u16), usize>,
    queries_dropped: u64,
    answers_dropped: u64,
    packets_dropped: u64,
}

impl PcapParser {
    /// `guest_addr` is the guest's address with its prefix length
    /// (`172.16.x.2/30`); without one the subnet is the address alone.
    pub fn new(guest_addr: &str) -> PcapParser {
        let mut parts = guest_addr.splitn(2, '/');
        let guest: Option<Ipv4Addr> = parts.next().and_then(|a| a.parse().ok());
        let prefix = match parts.next() {
            Some(p) => p.parse::<u32>().ok().filter(|&p| p <= 32),
            None => Some(32),
        };
        let subnet = guest.zip(prefix).map(|(g, p)| {
            let mask = u32::MAX.checked_shl(32 - p).unwrap_or(0);
            (u32::from(g) & mask, mask)
        });
        PcapParser {
            guest,
            subnet,
            base_us: None,
            queries: Vec::new(),
            pending: HashMap::new(),
            connections: Vec::new(),
            flows: HashMap::new(),
            queries_dropped: 0,
            answers_dropped: 0,
            packets_dropped: 0,
        }
    }

    /// Reads one file; stops at the first truncated or oversized record.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.feed_before(bytes, None);
    }

    /// [`PcapParser::feed`], but only packets captured before `before_us`
    /// (unix microseconds), if given.
    pub fn feed_before(&mut self, bytes: &[u8], before_us: Option<i64>) {
        // Reading from a slice fails only at its end, which ends the file.
        let _ = self.feed_from(bytes, before_us);
    }

    /// [`PcapParser::feed_before`] from a reader, one record at a time, so
    /// a 512 MB rotation is never held in memory whole. An I/O error ends
    /// the file early and is returned; what was read before it stays fed.
    pub fn feed_from(&mut self, r: impl Read, before_us: Option<i64>) -> io::Result<()> {
        records(r, |ts, data| {
            if before_us.is_some_and(|b| ts >= b) {
                return false;
            }
            let base = *self.base_us.get_or_insert(ts);
            self.frame((ts - base) as f64 / 1e6, data);
            true
        })
    }
}

/// First and last packet time (unix microseconds) and the packet count of
/// one capture file; `None` for a file with no packet.
pub fn packet_span(bytes: &[u8]) -> Option<(i64, i64, u64)> {
    packet_span_from(bytes).ok().flatten()
}

/// [`packet_span`] from a reader.
pub fn packet_span_from(r: impl Read) -> io::Result<Option<(i64, i64, u64)>> {
    let mut span: Option<(i64, i64, u64)> = None;
    records(r, |ts, _| {
        span = Some(match span {
            None => (ts, ts, 1),
            Some((first, _, n)) => (first, ts, n + 1),
        });
        true
    })?;
    Ok(span)
}

/// Time (unix microseconds) of the first packet of a capture file, reading
/// only that far; `None` for a file with no packet.
pub fn first_packet_from(r: impl Read) -> io::Result<Option<i64>> {
    let mut first = None;
    records(r, |ts, _| {
        first = Some(ts);
        false
    })?;
    Ok(first)
}

/// Calls `each(time_us, frame)` for every record of a pcap file, in order,
/// until it returns false; stops at the first truncated or oversized
/// record, or at once for a file that is not Ethernet pcap. Only one record
/// is in memory at a time. Errors other than the end of the input are
/// returned.
fn records(mut r: impl Read, mut each: impl FnMut(i64, &[u8]) -> bool) -> io::Result<()> {
    let mut header = [0u8; 24];
    if !read_full(&mut r, &mut header)? {
        return Ok(());
    }
    let (big, nanos) = match header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
        _ => return Ok(()),
    };
    let u32_at = |b: &[u8], at: usize| -> u32 {
        let w = [b[at], b[at + 1], b[at + 2], b[at + 3]];
        if big {
            u32::from_be_bytes(w)
        } else {
            u32::from_le_bytes(w)
        }
    };
    if u32_at(&header, 20) != LINKTYPE_ETHERNET {
        return Ok(());
    }
    let mut data = Vec::new();
    loop {
        let mut rec = [0u8; 16];
        if !read_full(&mut r, &mut rec)? {
            return Ok(());
        }
        let (sec, frac, incl) = (u32_at(&rec, 0), u32_at(&rec, 4), u32_at(&rec, 8));
        let Some(len) = usize::try_from(incl).ok().filter(|&n| n <= MAX_RECORD) else {
            return Ok(());
        };
        data.resize(len, 0);
        if !read_full(&mut r, &mut data)? {
            return Ok(());
        }
        let frac_us = if nanos { frac / 1000 } else { frac };
        let ts = i64::from(sec) * 1_000_000 + i64::from(frac_us);
        if !each(ts, &data) {
            return Ok(());
        }
    }
}

/// Fills `buf`; false when the input ends first (a truncated file ends the
/// read, it is not an error).
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    match r.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

impl PcapParser {
    /// The summary; when a cap was reached, `lost` says what was left out.
    pub fn finish(self) -> PcapSummary {
        let mut connections = self.connections;
        connections.sort_by(|a, b| a.first.total_cmp(&b.first));
        let mut why = Vec::new();
        if self.queries_dropped > 0 {
            why.push(format!(
                "{} DNS queries after the first {MAX_QUERIES} were not recorded",
                self.queries_dropped
            ));
        }
        if self.packets_dropped > 0 {
            why.push(format!(
                "{} packets of flows after the first {MAX_CONNECTIONS} were not recorded",
                self.packets_dropped
            ));
        }
        PcapSummary {
            queries: self.queries,
            connections,
            lost: (!why.is_empty()).then(|| why.join("; ")),
            queries_dropped: self.queries_dropped,
            answers_dropped: self.answers_dropped,
            packets_dropped: self.packets_dropped,
        }
    }

    fn frame(&mut self, t: f64, f: &[u8]) {
        // Skip 802.1Q and 802.1ad tags: the host strips priority tags (VID 0)
        // and routes what is inside as plain IPv4, and it keeps stripping
        // while the next one is VID 0 too, so no fixed number of tags is
        // enough. Each tag moves on 4 bytes, so the frame length bounds this.
        let mut off = 12;
        while matches!(f.get(off..off + 2), Some([0x81, 0x00] | [0x88, 0xa8])) {
            off += 4;
        }
        if f.get(off..off + 2) != Some(&[0x08, 0x00]) {
            return;
        }
        let Some(ip) = f.get(off + 2..) else { return };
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
        if dst == guest && src != guest {
            let port = ports.map_or(0, |(s, _)| s);
            if let Some(&i) = self.flows.get(&(proto, guest, src, port)) {
                self.connections[i].replied = true;
            }
            return;
        }
        // Anything else on the tap was sent by the guest: from its own
        // address, or from one it made up. The host only sends into the tap
        // to the guest or from its own end of the subnet, and replies to a
        // made-up source never come back this way.
        if src != guest && !self.spoofable(src) {
            return;
        }
        let port = ports.map_or(0, |(_, d)| d);
        let key = (proto, src, dst, port);
        let i = match self.flows.get(&key) {
            Some(&i) => i,
            None if self.connections.len() >= MAX_CONNECTIONS => {
                self.packets_dropped += 1;
                return;
            }
            None => {
                self.connections.push(Connection {
                    proto: proto.to_string(),
                    dst: dst.to_string(),
                    port,
                    first: t,
                    last: t,
                    packets: 0,
                    bytes: 0,
                    replied: false,
                    spoofed_src: (src != guest).then(|| src.to_string()),
                });
                self.flows.insert(key, self.connections.len() - 1);
                self.connections.len() - 1
            }
        };
        let c = &mut self.connections[i];
        c.last = t;
        c.packets += 1;
        c.bytes += len;
    }

    /// Whether a packet with source `src` (not the guest's) can have come
    /// from the guest and been forwarded. Sources in the guest's subnet
    /// are the host's own or ones Linux drops as martian, and so are
    /// unspecified, loopback, multicast and broadcast sources.
    fn spoofable(&self, src: Ipv4Addr) -> bool {
        let in_subnet = self
            .subnet
            .is_some_and(|(net, mask)| u32::from(src) & mask == net);
        !(in_subnet
            || src.is_unspecified()
            || src.is_loopback()
            || src.is_multicast()
            || src.is_broadcast())
    }

    fn dns(&mut self, t: f64, m: &[u8]) {
        let Some(msg) = parse_message(m) else { return };
        let key = (msg.id, msg.name.to_ascii_lowercase());
        if !msg.response {
            if !self.pending.contains_key(&key) {
                // `pending` only grows here, so this caps it too.
                if self.queries.len() >= MAX_QUERIES {
                    self.queries_dropped += 1;
                    return;
                }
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
        self.answers_dropped += msg.answers_dropped;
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
    /// Answers parsed but not kept (past [`MAX_ANSWERS`] or
    /// [`MAX_ANSWER_BYTES`]).
    answers_dropped: u64,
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
    let mut answer_bytes = 0usize;
    let mut answers_dropped = 0u64;
    for _ in 0..an {
        let (_, next) = read_name(m, at)?;
        let rtype = be16(m, next)?;
        let rdlen = usize::from(be16(m, next + 8)?);
        let start = next + 10;
        let rdata = m.get(start..start.checked_add(rdlen)?)?;
        let answer = match (rtype, rdata.len()) {
            (1, 4) => Ipv4Addr::from(<[u8; 4]>::try_from(rdata).ok()?).to_string(),
            (28, 16) => Ipv6Addr::from(<[u8; 16]>::try_from(rdata).ok()?).to_string(),
            (5, _) => format!("CNAME {}", read_name(m, start)?.0),
            (t, _) => type_name(t),
        };
        // Every answer is still parsed, so a bad one rejects the message
        // as before; only the kept ones are bounded.
        if answers.len() < MAX_ANSWERS && answer_bytes + answer.len() <= MAX_ANSWER_BYTES {
            answer_bytes += answer.len();
            answers.push(answer);
        } else {
            answers_dropped += 1;
        }
        at = start + rdlen;
    }
    Some(Message {
        id,
        response: flags & 0x8000 != 0,
        rcode: (flags & 0x000f) as u8,
        name,
        qtype,
        answers,
        answers_dropped,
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

    /// A guest that sends from an address that is not its own (raw socket
    /// or alias) still shows up as outbound, with the made-up source
    /// recorded. The host's own end of the subnet is not counted.
    #[test]
    fn spoofed_sources_count_as_outbound() {
        let spoofed = [203, 0, 113, 7];
        let host_end = [172, 16, 33, 1];
        let file = pcap(&[
            (0.0, tcp_syn(spoofed, [1, 2, 3, 4], 40000, 443)),
            (0.1, tcp_syn(spoofed, [1, 2, 3, 4], 40001, 443)),
            (
                0.2,
                udp_dns(host_end, [224, 0, 0, 251], 5353, 5353, &[0; 12]),
            ),
            (0.3, tcp_syn(GUEST, [1, 2, 3, 4], 40002, 443)),
            (0.4, tcp_syn([1, 2, 3, 4], GUEST, 443, 40002)),
            (
                0.5,
                udp_dns([0, 0, 0, 0], [255, 255, 255, 255], 68, 67, &[]),
            ),
        ]);
        let s = parse_pcap(&file, "172.16.33.2/30");
        assert_eq!(s.connections.len(), 2, "{:?}", s.connections);
        let spoof = &s.connections[0];
        assert_eq!(
            (spoof.dst.as_str(), spoof.port, spoof.packets),
            ("1.2.3.4", 443, 2)
        );
        assert_eq!(spoof.spoofed_src.as_deref(), Some("203.0.113.7"));
        assert!(
            !spoof.replied,
            "a reply to the guest is not one to the spoof"
        );
        let own = &s.connections[1];
        assert_eq!(own.spoofed_src, None);
        assert!(own.replied);
        let v: serde_json::Value = serde_json::from_str(&connections_json(&s)).unwrap();
        assert_eq!(v["connections"][0]["spoofed_src"], "203.0.113.7");
        assert_eq!(v["connections"][0]["dst"], "1.2.3.4");
        assert!(v["connections"][1].get("spoofed_src").is_none());
        assert_eq!(v["complete"], true);

        // Without a prefix only the guest's own address is its subnet.
        let p = PcapParser::new("172.16.33.2");
        assert!(p.spoofable(Ipv4Addr::from(host_end)));
        let p = PcapParser::new("172.16.33.2/30");
        assert!(!p.spoofable(Ipv4Addr::from(host_end)));
        assert!(!p.spoofable(Ipv4Addr::new(172, 16, 33, 3)));
        assert!(!p.spoofable(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(p.spoofable(Ipv4Addr::new(172, 16, 33, 6)));
    }

    /// Puts a VLAN tag with ethertype `tpid` and VLAN id `vid` after the MAC
    /// addresses of `frame`.
    fn tagged(tpid: u16, vid: u16, frame: Vec<u8>) -> Vec<u8> {
        let mut f = frame[..12].to_vec();
        f.extend_from_slice(&tpid.to_be_bytes());
        f.extend_from_slice(&vid.to_be_bytes());
        f.extend_from_slice(&frame[12..]);
        f
    }

    /// Priority tagged (VID 0) frames are routed by the host as plain IPv4,
    /// so their flows and DNS queries must not disappear from the evidence.
    #[test]
    fn vlan_tagged_frames_are_read() {
        let c2 = [198, 51, 100, 9];
        let stacked = tagged(
            0x88a8,
            0,
            tagged(0x8100, 0, tcp_syn(GUEST, [1, 2, 3, 4], 40001, 443)),
        );
        let deep = (0..5).fold(tcp_syn(GUEST, [5, 6, 7, 8], 40002, 80), |f, _| {
            tagged(0x8100, 0, f)
        });
        let file = pcap(&[
            (0.0, tagged(0x8100, 0, tcp_syn(GUEST, c2, 40000, 443))),
            (0.1, tcp_syn(c2, GUEST, 443, 40000)),
            (
                0.2,
                tagged(
                    0x8100,
                    0,
                    udp_dns(GUEST, RESOLVER, 5555, 53, &dns_query(7, "evil.example")),
                ),
            ),
            (0.3, stacked),
            (0.4, deep),
            // A tag with nothing after it is skipped, not a panic.
            (
                0.5,
                vec![0; 12].into_iter().chain([0x81, 0x00, 0]).collect(),
            ),
        ]);
        let s = parse_pcap(&file, "172.16.33.2/30");
        let dsts: Vec<_> = s
            .connections
            .iter()
            .map(|c| (c.dst.as_str(), c.port))
            .collect();
        assert!(dsts.contains(&("198.51.100.9", 443)), "{dsts:?}");
        assert!(dsts.contains(&("8.8.8.8", 53)), "{dsts:?}");
        assert!(dsts.contains(&("1.2.3.4", 443)), "{dsts:?}");
        assert!(dsts.contains(&("5.6.7.8", 80)), "{dsts:?}");
        let c = s
            .connections
            .iter()
            .find(|c| c.dst == "198.51.100.9")
            .unwrap();
        assert!(c.replied, "the untagged reply matches the tagged SYN");
        assert_eq!(s.queries.len(), 1, "{:?}", s.queries);
        assert_eq!(s.queries[0].name, "evil.example");
    }

    /// A flood of distinct queries keeps at most MAX_QUERIES records,
    /// counts the rest, and marks the evidence incomplete.
    #[test]
    fn query_flood_is_capped_and_counted() {
        let extra = 7u64;
        let mut p = PcapParser::new("172.16.33.2/30");
        let frames: Vec<(f64, Vec<u8>)> = (0..MAX_QUERIES as u64 + extra)
            .map(|i| {
                let name = format!("q{i}.test");
                let q = dns_query((i % 65536) as u16, &name);
                (0.0, udp_dns(GUEST, RESOLVER, 40000, 53, &q))
            })
            .collect();
        p.feed(&pcap(&frames));
        // A repeat of an already recorded query is not a drop.
        p.feed(&pcap(&frames[..1]));
        assert!(p.pending.len() <= MAX_QUERIES);
        let s = p.finish();
        assert_eq!(s.queries.len(), MAX_QUERIES);
        assert_eq!(s.queries_dropped, extra);
        let why = s.lost.clone().unwrap();
        assert!(why.contains("7 DNS queries"), "{why}");
        let v: serde_json::Value = serde_json::from_str(&dns_json(&s)).unwrap();
        assert_eq!(v["complete"], false);
        assert_eq!(v["queries_dropped"], extra);
        assert_eq!(v["queries"].as_array().unwrap().len(), MAX_QUERIES);
    }

    /// A flood of distinct destinations keeps at most MAX_CONNECTIONS
    /// flows; packets of new flows past it are counted, and flows already
    /// recorded still count their packets.
    #[test]
    fn flow_flood_is_capped_and_counted() {
        let extra = 5u64;
        let frames: Vec<(f64, Vec<u8>)> = (0..MAX_CONNECTIONS as u64 + extra)
            .map(|i| {
                let dst = [10, (i >> 16) as u8, (i >> 8) as u8, i as u8];
                (0.0, tcp_syn(GUEST, dst, 40000, 443))
            })
            .collect();
        let mut p = PcapParser::new("172.16.33.2/30");
        p.feed(&pcap(&frames));
        p.feed(&pcap(&frames[..1]));
        assert!(p.flows.len() <= MAX_CONNECTIONS);
        let s = p.finish();
        assert_eq!(s.connections.len(), MAX_CONNECTIONS);
        assert_eq!(s.packets_dropped, extra);
        assert_eq!(s.connections[0].packets, 2);
        let v: serde_json::Value = serde_json::from_str(&connections_json(&s)).unwrap();
        assert_eq!(v["complete"], false);
        assert_eq!(v["packets_dropped"], extra);
        assert!(v["lost"].as_str().unwrap().contains("5 packets"));
    }

    /// A response with more answers than are kept: the first are kept,
    /// the rest counted, and the record stays answered.
    #[test]
    fn answers_per_query_are_capped() {
        let many: Vec<[u8; 4]> = (0..MAX_ANSWERS as u8 + 4).map(|i| [10, 0, 0, i]).collect();
        let file = pcap(&[
            (
                0.0,
                udp_dns(GUEST, RESOLVER, 40000, 53, &dns_query(1, "many.test")),
            ),
            (
                0.1,
                udp_dns(
                    RESOLVER,
                    GUEST,
                    53,
                    40000,
                    &dns_response(1, "many.test", 0, &many),
                ),
            ),
        ]);
        let s = parse_pcap(&file, "172.16.33.2/30");
        assert_eq!(s.queries[0].status, DnsStatus::Answered);
        assert_eq!(s.queries[0].answers.len(), MAX_ANSWERS);
        assert_eq!(s.queries[0].answers[0], "10.0.0.0");
        assert_eq!(s.answers_dropped, 4);
        // Trimmed answers do not make the capture incomplete.
        assert_eq!(s.lost, None);
        let v: serde_json::Value = serde_json::from_str(&dns_json(&s)).unwrap();
        assert_eq!(v["answers_dropped"], 4);
        assert_eq!(v["queries_dropped"], 0);
        assert_eq!(v["complete"], true);
    }

    /// Reading from a stream gives what reading the bytes does, a read
    /// error is returned with what came before it kept, and a record
    /// longer than any tcpdump writes ends the file without allocating it.
    #[test]
    fn streamed_reads_match_and_report_errors() {
        let file = example_file();
        let mut p = PcapParser::new("172.16.33.2/30");
        p.feed_from(io::Cursor::new(&file), None).unwrap();
        assert_eq!(p.finish(), parse_pcap(&file, "172.16.33.2/30"));
        assert_eq!(
            packet_span_from(io::Cursor::new(&file)).unwrap(),
            packet_span(&file)
        );
        assert_eq!(
            first_packet_from(io::Cursor::new(&file)).unwrap(),
            packet_span(&file).map(|(first, _, _)| first)
        );
        assert_eq!(first_packet_from(io::empty()).unwrap(), None);

        /// The file, then an I/O error instead of the end.
        struct Failing<'a>(&'a [u8]);
        impl Read for Failing<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Err(io::Error::other("disk gone"));
                }
                let n = buf.len().min(self.0.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        // The first record whole, then a failure inside the second.
        let first_end = 24 + 16 + u32::from_le_bytes(file[32..36].try_into().unwrap()) as usize;
        let mut p = PcapParser::new("172.16.33.2/30");
        let e = p
            .feed_from(Failing(&file[..first_end + 4]), None)
            .unwrap_err();
        assert_eq!(e.to_string(), "disk gone");
        assert_eq!(p.finish().queries.len(), 1);

        let mut huge = pcap(&[]);
        huge.extend_from_slice(&[0; 8]);
        huge.extend_from_slice(&(MAX_RECORD as u32 + 1).to_le_bytes());
        huge.extend_from_slice(&(MAX_RECORD as u32 + 1).to_le_bytes());
        huge.extend(std::iter::repeat_n(0u8, MAX_RECORD + 1));
        assert_eq!(packet_span(&huge), None);
    }
}

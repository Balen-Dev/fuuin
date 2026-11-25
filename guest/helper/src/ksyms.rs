//! Kernel symbols: once at start, as root, the whole of `/proc/kallsyms`
//! goes to the host as `ksym` lines (`text` chunks of at most
//! [`CHUNK_BYTES`], split at line ends), then one `done: true` line. The
//! file is read in full first, so the dump shows the kernel as it was at
//! boot, before the console login; only the sending is paced.
//!
//! All-zero addresses (`kptr_restrict`) are sent as they are: the host
//! notices. A read error or a dump past [`MAX_DUMP_BYTES`] sends what was
//! read without the `done` line, so the host records the dump incomplete.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::clock;
use crate::proto::{self, KsymLine, Out, Stream};
use crate::sender::Outbox;

const KALLSYMS: &str = "/proc/kallsyms";
/// Longest `text` per line.
pub const CHUNK_BYTES: usize = 32 * 1024;
/// Most bytes read from `/proc/kallsyms`: the host keeps no more than this.
pub const MAX_DUMP_BYTES: usize = 8 * 1024 * 1024;
/// How often a paced send rechecks `stop`.
const ROOM_POLL: Duration = Duration::from_secs(1);

/// Reads at most `cap` bytes of `r`. The flag is true when the whole input
/// was read (end of file reached within `cap`, no error).
pub fn read_dump(r: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    // One byte past the cap tells "exactly cap" from "more than cap".
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    let read = r.take(limit).read_to_end(&mut buf);
    let over = buf.len() > cap;
    buf.truncate(cap);
    (buf, read.is_ok() && !over)
}

/// `dump` split into `text` chunks of at most `max` bytes, each ending at
/// a line end where one exists in range (a longer line is cut at a UTF-8
/// boundary). Invalid UTF-8 is replaced.
pub fn chunks(dump: &[u8], max: usize) -> Vec<String> {
    let text = String::from_utf8_lossy(dump);
    let mut rest: &str = &text;
    let mut out = Vec::new();
    while !rest.is_empty() {
        if rest.len() <= max {
            out.push(rest.to_string());
            break;
        }
        // The last line end within `max` bytes; else the last char boundary.
        let window = &rest.as_bytes()[..max];
        let cut = match window.iter().rposition(|&b| b == b'\n') {
            Some(i) => i + 1,
            // `max` below one char's width: that char alone.
            None => (1..=max)
                .rev()
                .chain(max + 1..rest.len())
                .find(|&i| rest.is_char_boundary(i))
                .unwrap_or(rest.len()),
        };
        let (head, tail) = rest.split_at(cut);
        out.push(head.to_string());
        rest = tail;
    }
    out
}

/// Serializes a `ksym` line for `Outbox::send` (`"n":0` placeholder, no
/// newline).
fn body(text: Option<String>, done: bool) -> String {
    let mut s = proto::encode(&Out::Ksym(KsymLine {
        guest_t: clock::guest_now(),
        n: 0,
        text,
        done,
    }));
    s.pop();
    s
}

/// Longest `text` once JSON-escaped, with room under the line budget for
/// the rest of the line.
const MAX_TEXT_ENCODED: usize = proto::MAX_LINE_BYTES - 1024;

/// Pushes `text` to `out`, first halved (at line ends where it can be)
/// until each piece takes at most `max` bytes once JSON-escaped. Plain
/// kallsyms text (a tab and a newline per symbol) never needs it; control
/// bytes, six bytes each once escaped, would.
fn fit(text: String, max: usize, out: &mut Vec<String>) {
    if proto::json_str_len(&text) <= max || text.chars().nth(1).is_none() {
        out.push(text);
        return;
    }
    for piece in chunks(text.as_bytes(), text.len() / 2) {
        fit(piece, max, out);
    }
}

/// The lines for one dump: its chunks, then the `done` line when
/// `complete`.
pub fn bodies(dump: &[u8], complete: bool) -> Vec<String> {
    let mut texts = Vec::new();
    for t in chunks(dump, CHUNK_BYTES) {
        fit(t, MAX_TEXT_ENCODED, &mut texts);
    }
    let mut out: Vec<String> = texts.into_iter().map(|t| body(Some(t), false)).collect();
    if complete {
        out.push(body(None, true));
    }
    out
}

/// Queues `lines` on the `ksym` stream, each only once the stream's replay
/// ring has room for it, so a dump never overflows the ring before the host
/// acks. Returns early (sending no more) once `stop` is set.
fn send_paced(outbox: &Outbox, stop: &AtomicBool, lines: Vec<String>) {
    for l in lines {
        while !outbox.wait_room(Stream::Ksym, l.len(), ROOM_POLL) {
            if stop.load(Ordering::SeqCst) {
                return;
            }
        }
        outbox.send(Stream::Ksym, l);
    }
}

/// The kallsyms thread: one dump, then it returns. A `/proc/kallsyms` that
/// cannot be opened sends nothing, and the host records `missing`.
pub fn run(outbox: Arc<Outbox>, stop: Arc<AtomicBool>) {
    let Ok(f) = std::fs::File::open(KALLSYMS) else {
        return;
    };
    let (dump, complete) = read_dump(f, MAX_DUMP_BYTES);
    let lines = bodies(&dump, complete);
    drop(dump);
    send_paced(&outbox, &stop, lines);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    /// A fake `/proc/kallsyms`: `lines` symbol lines of 40-odd bytes.
    fn fake_kallsyms(lines: usize) -> Vec<u8> {
        let mut s = String::new();
        for i in 0..lines {
            s.push_str(&format!("ffff8000{:08x} T sym_{i}\n", 0x0801_0000 + i * 16));
        }
        s.into_bytes()
    }

    /// Yields its bytes in small reads, like a proc file.
    struct Dribble(Vec<u8>, usize);

    impl Read for Dribble {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(1000).min(self.0.len() - self.1);
            buf[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
            self.1 += n;
            Ok(n)
        }
    }

    /// Fails after its first read.
    struct Broken(bool);

    impl Read for Broken {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if std::mem::replace(&mut self.0, true) {
                return Err(io::Error::other("gone"));
            }
            let l = b"ffff800008010000 T _stext\n";
            buf[..l.len()].copy_from_slice(l);
            Ok(l.len())
        }
    }

    fn parse(l: &str) -> serde_json::Value {
        serde_json::from_str(l).unwrap()
    }

    #[test]
    fn chunks_are_32k_and_end_with_done() {
        let fake = fake_kallsyms(5000);
        assert!(fake.len() > 4 * CHUNK_BYTES);
        let (dump, complete) = read_dump(Dribble(fake.clone(), 0), MAX_DUMP_BYTES);
        assert!(complete);
        assert_eq!(dump, fake);

        let lines = bodies(&dump, complete);
        let (last, chunks) = lines.split_last().unwrap();
        let mut joined = String::new();
        for l in chunks {
            let v = parse(l);
            assert_eq!(v["s"], "ksym");
            assert_eq!(v["n"], 0, "the queue numbers the line");
            assert_eq!(v["done"], false);
            let t = v["text"].as_str().unwrap();
            assert!(t.len() <= CHUNK_BYTES, "chunk of {} bytes", t.len());
            assert!(t.ends_with('\n'), "chunks end at a line end");
            joined.push_str(t);
        }
        // Full chunks: only the last text chunk is short.
        for l in &chunks[..chunks.len() - 1] {
            let t = parse(l)["text"].as_str().unwrap().len();
            assert!(t > CHUNK_BYTES - 64, "short middle chunk of {t} bytes");
        }
        assert_eq!(joined.as_bytes(), &fake[..]);
        let end = parse(last);
        assert_eq!(end["done"], true);
        assert!(end.get("text").is_none());
    }

    #[test]
    fn all_zero_addresses_are_still_sent() {
        let dump = b"0000000000000000 T _stext\n0000000000000000 t foo\n";
        let lines = bodies(dump, true);
        assert_eq!(lines.len(), 2);
        assert_eq!(parse(&lines[0])["text"], std::str::from_utf8(dump).unwrap());
    }

    #[test]
    fn an_unfinished_read_sends_no_done() {
        let (dump, complete) = read_dump(Broken(false), MAX_DUMP_BYTES);
        assert!(!complete);
        assert_eq!(dump, b"ffff800008010000 T _stext\n");
        let lines = bodies(&dump, complete);
        assert_eq!(lines.len(), 1);
        assert_eq!(parse(&lines[0])["done"], false);

        // Past the cap: the first `cap` bytes, not complete.
        let fake = fake_kallsyms(100);
        let (dump, complete) = read_dump(Dribble(fake.clone(), 0), 1000);
        assert!(!complete);
        assert_eq!(dump, &fake[..1000]);
        // Exactly at the cap is complete.
        let (dump, complete) = read_dump(Dribble(fake.clone(), 0), fake.len());
        assert!(complete);
        assert_eq!(dump, fake);
    }

    #[test]
    fn a_long_line_is_cut_at_a_char_boundary() {
        let mut dump = "é".repeat(40).into_bytes();
        dump.push(b'\n');
        let c = chunks(&dump, 7);
        assert!(c.iter().all(|t| t.len() <= 7 && !t.is_empty()));
        assert_eq!(c.concat().as_bytes(), &dump[..]);
        assert!(chunks(b"", 7).is_empty());
        // Narrower than one char: one char per chunk, never a split char.
        assert_eq!(chunks("éé".as_bytes(), 1), ["é", "é"]);
    }

    #[test]
    fn a_chunk_of_control_bytes_is_split_to_fit_the_host_line() {
        let mut dump = Vec::new();
        for _ in 0..2000 {
            dump.extend_from_slice(&[1u8; 40]);
            dump.push(b'\n');
        }
        let lines = bodies(&dump, true);
        let mut text = String::new();
        for l in &lines {
            let sent = l.replacen("\"n\":0", &format!("\"n\":{}", u64::MAX), 1);
            assert!(sent.len() < proto::MAX_LINE_BYTES, "{} bytes", sent.len());
            if let Some(t) = parse(l)["text"].as_str() {
                assert!(t.ends_with('\n'), "split at line ends");
                text.push_str(t);
            }
        }
        assert_eq!(text.as_bytes(), &dump[..], "nothing lost");
        assert_eq!(parse(lines.last().unwrap())["done"], true);
    }

    /// The length `Outbox::send` stores for the `i`-th line (from 0).
    fn numbered_len(l: &str, i: usize) -> usize {
        l.replacen("\"n\":0", &format!("\"n\":{}", i + 1), 1).len()
    }

    #[test]
    fn paced_sends_wait_for_ring_room() {
        // A ring one byte short of the first 12 lines as stored: line 12
        // ("n":12, two bytes over its placeholder) must wait. A room check
        // on the placeholder's length would let it in and drop line 1.
        let lines = bodies(&fake_kallsyms(25_000), true);
        assert!(lines.len() > 12);
        let cap: usize = lines[..12]
            .iter()
            .enumerate()
            .map(|(i, l)| numbered_len(l, i))
            .sum();
        let outbox = Outbox::with_capacity(cap - 1);
        let stop = AtomicBool::new(true);
        send_paced(&outbox, &stop, lines);
        // Nothing dropped: no gap was recorded, and the ring holds what fit.
        assert_eq!(outbox.queued(), 11);
        assert_eq!(outbox.pending_gaps(), 0);
    }

    #[test]
    fn an_ack_lets_the_rest_of_the_dump_go() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;

        let dump = fake_kallsyms(5000);
        let lines = bodies(&dump, true);
        let total = lines.len();
        // Room for two lines at a time: the dump only gets out on acks.
        let outbox = Outbox::with_capacity(lines[0].len() * 2 + 8);
        let (tx, rx) = mpsc::channel::<UnixStream>();
        let ob = Arc::clone(&outbox);
        std::thread::spawn(move || {
            crate::sender::run(ob, None, move || {
                rx.recv()
                    .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))
            })
        });
        let (guest, host) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        tx.send(guest).unwrap();
        let mut w = host.try_clone().unwrap();
        let mut r = BufReader::new(host);

        let ob = Arc::clone(&outbox);
        let stop = Arc::new(AtomicBool::new(false));
        let st = Arc::clone(&stop);
        let sending = std::thread::spawn(move || send_paced(&ob, &st, lines));

        let mut read = || {
            let mut l = String::new();
            r.read_line(&mut l).expect("host read");
            serde_json::from_str::<serde_json::Value>(&l).unwrap()
        };
        assert_eq!(read()["s"], "hello");
        w.write_all(b"{\"c\":\"hello\",\"seen\":{}}\n").unwrap();
        let mut text = String::new();
        for want in 1..=total as u64 {
            let v = read();
            assert_eq!(v["s"], "ksym");
            assert_eq!(v["n"], want);
            if let Some(t) = v["text"].as_str() {
                text.push_str(t);
            }
            if want == total as u64 {
                assert_eq!(v["done"], true);
            }
            let ack = format!("{{\"c\":\"ack\",\"seen\":{{\"ksym\":{want}}}}}\n");
            w.write_all(ack.as_bytes()).unwrap();
        }
        sending.join().unwrap();
        assert_eq!(text.as_bytes(), &dump[..]);
        assert_eq!(outbox.pending_gaps(), 0);
        stop.store(true, Ordering::SeqCst);
    }
}

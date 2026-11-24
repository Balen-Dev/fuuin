//! Per-stream replay queue: numbered lines kept until the host acks them.

use std::collections::VecDeque;

pub struct StreamQueue {
    cap_bytes: usize,
    lines: VecDeque<(u64, String)>,
    bytes: usize,
    next: u64,
    dropped: u64,
}

impl StreamQueue {
    pub fn new(cap_bytes: usize) -> Self {
        Self {
            cap_bytes,
            lines: VecDeque::new(),
            bytes: 0,
            next: 1,
            dropped: 0,
        }
    }

    /// Stores a line, numbering from 1. Drops the oldest lines when over capacity.
    pub fn push(&mut self, line: String) -> u64 {
        let n = self.next;
        self.next += 1;
        self.bytes += line.len();
        self.lines.push_back((n, line));
        while self.bytes > self.cap_bytes {
            match self.lines.pop_front() {
                Some((_, old)) => {
                    self.bytes -= old.len();
                    self.dropped += 1;
                }
                None => break,
            }
        }
        n
    }

    /// Frees every line numbered `seen` or lower.
    pub fn ack(&mut self, seen: u64) {
        while let Some((n, _)) = self.lines.front() {
            if *n > seen {
                break;
            }
            if let Some((_, l)) = self.lines.pop_front() {
                self.bytes -= l.len();
            }
        }
    }

    /// Lines the host has not seen, numbered above `seen`, oldest first.
    pub fn unacked_from(&self, seen: u64) -> Vec<(u64, &str)> {
        self.lines
            .iter()
            .filter(|(n, _)| *n > seen)
            .map(|(n, l)| (*n, l.as_str()))
            .collect()
    }

    /// Lines dropped to overflow since the last call.
    pub fn take_dropped(&mut self) -> u64 {
        std::mem::take(&mut self.dropped)
    }

    /// The number the next pushed line will get.
    pub fn next_n(&self) -> u64 {
        self.next
    }

    pub fn pending(&self) -> usize {
        self.lines.len()
    }

    /// Whether a line of `len` bytes fits without dropping an older one.
    /// A line longer than the whole ring never fits; it is always "room".
    pub fn has_room(&self, len: usize) -> bool {
        len > self.cap_bytes || self.bytes + len <= self.cap_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_lines_from_one() {
        let mut q = StreamQueue::new(1024);
        assert_eq!(q.next_n(), 1);
        assert_eq!(q.push("a".into()), 1);
        assert_eq!(q.push("b".into()), 2);
        assert_eq!(q.next_n(), 3);
        assert_eq!(q.pending(), 2);
    }

    #[test]
    fn ack_frees_and_unacked_from_replays() {
        let mut q = StreamQueue::new(1024);
        for l in ["a", "b", "c", "d"] {
            q.push(l.into());
        }
        q.ack(2);
        assert_eq!(q.pending(), 2);
        // The host asks below the acked point: acked lines are gone.
        assert_eq!(q.unacked_from(0), vec![(3, "c"), (4, "d")]);
        assert_eq!(q.unacked_from(3), vec![(4, "d")]);
        assert!(q.unacked_from(4).is_empty());
    }

    #[test]
    fn has_room_until_full_and_after_ack() {
        let mut q = StreamQueue::new(4);
        assert!(q.has_room(4));
        q.push("aaa".into());
        assert!(q.has_room(1));
        assert!(!q.has_room(2));
        // Longer than the ring: waiting would never help.
        assert!(q.has_room(5));
        q.ack(1);
        assert!(q.has_room(4));
    }

    #[test]
    fn ring_overflow_drops_oldest_and_counts() {
        let mut q = StreamQueue::new(4);
        for l in ["aa", "bb", "cc", "dd"] {
            q.push(l.into());
        }
        // Capacity 4 bytes holds two 2-byte lines; the two oldest were dropped.
        assert_eq!(q.pending(), 2);
        assert_eq!(q.unacked_from(0), vec![(3, "cc"), (4, "dd")]);
        assert_eq!(q.take_dropped(), 2);
        assert_eq!(q.take_dropped(), 0);
        assert_eq!(q.next_n(), 5);
    }
}

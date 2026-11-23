//! Pid tree with sample membership.
//!
//! A removed pid that still has live children stays as a dead entry so the
//! children's ancestry remains walkable; it is pruned (along with any dead
//! ancestors it was holding up) when its last child goes.
use std::collections::{BTreeSet, HashMap};

/// Maximum entries kept.
pub const MAX_ENTRIES: usize = 32768;

struct Node {
    ppid: u32,
    exe: String,
    sample: bool,
    alive: bool,
    children: u32,
    /// Insertion order; lower is older.
    seq: u64,
}

pub struct Pids {
    nodes: HashMap<u32, Node>,
    /// Dead entries (those still held up by live children), oldest first.
    dead: BTreeSet<(u64, u32)>,
    /// Every entry by insertion order, for the fallback eviction.
    order: BTreeSet<(u64, u32)>,
    next_seq: u64,
    cap: usize,
}

impl Pids {
    pub fn new() -> Self {
        Self::with_cap(MAX_ENTRIES)
    }

    pub fn with_cap(cap: usize) -> Self {
        Pids {
            nodes: HashMap::new(),
            dead: BTreeSet::new(),
            order: BTreeSet::new(),
            next_seq: 0,
            cap: cap.max(1),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn insert(&mut self, pid: u32, ppid: u32, exe: String, sample: bool) {
        // Pid reuse: forget the old entry's place but keep its children link.
        let mut children = 0;
        if let Some(old) = self.nodes.remove(&pid) {
            self.dead.remove(&(old.seq, pid));
            self.order.remove(&(old.seq, pid));
            children = old.children;
            self.unlink(old.ppid);
        } else if self.nodes.len() >= self.cap {
            self.evict();
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        if let Some(p) = self.nodes.get_mut(&ppid) {
            p.children += 1;
        }
        self.order.insert((seq, pid));
        self.nodes.insert(
            pid,
            Node {
                ppid,
                exe,
                sample,
                alive: true,
                children,
                seq,
            },
        );
    }

    /// Mark `pid` exited. It is dropped now if childless, otherwise it lingers
    /// as a dead entry until its last child is removed.
    pub fn remove(&mut self, pid: u32) {
        let Some(n) = self.nodes.get_mut(&pid) else {
            return;
        };
        if n.children == 0 {
            self.drop_entry(pid);
        } else if n.alive {
            n.alive = false;
            self.dead.insert((n.seq, pid));
        }
    }

    pub fn parent(&self, pid: u32) -> Option<u32> {
        self.nodes.get(&pid).map(|n| n.ppid)
    }

    /// The image `pid` last ran (as recorded at fork or exec).
    pub fn exe(&self, pid: u32) -> Option<&str> {
        self.nodes.get(&pid).map(|n| n.exe.as_str())
    }

    pub fn is_sample(&self, pid: u32) -> bool {
        self.nodes.get(&pid).is_some_and(|n| n.sample)
    }

    // For the file thread (a later task): a write by a sample process.
    #[allow(dead_code)]
    pub fn set_sample(&mut self, pid: u32) {
        if let Some(n) = self.nodes.get_mut(&pid) {
            n.sample = true;
        }
    }

    /// A new child of `ppid` is sample when its parent is.
    pub fn inherits(&self, ppid: u32) -> bool {
        self.is_sample(ppid)
    }

    /// Remove an entry, then prune dead ancestors it was the last child of.
    fn drop_entry(&mut self, pid: u32) {
        let Some(n) = self.nodes.remove(&pid) else {
            return;
        };
        self.dead.remove(&(n.seq, pid));
        self.order.remove(&(n.seq, pid));
        self.unlink(n.ppid);
    }

    /// One fewer child for `ppid`; prune it if it is dead and now childless.
    fn unlink(&mut self, ppid: u32) {
        let Some(p) = self.nodes.get_mut(&ppid) else {
            return;
        };
        p.children = p.children.saturating_sub(1);
        if p.children == 0 && !p.alive {
            self.drop_entry(ppid);
        }
    }

    /// Make room for one entry. "Oldest" means lowest insertion sequence.
    /// Prefer the oldest dead entry (an exited process only kept for ancestry);
    /// failing that, the oldest childless non-sample entry, and only as a last
    /// resort a sample one (its exit event was evidently missed). Dropping an entry orphans any children; their `parent` lookups
    /// still work because each node stores its own ppid.
    fn evict(&mut self) {
        let childless = |sample: bool| {
            self.order.iter().map(|&(_, pid)| pid).find(|pid| {
                self.nodes
                    .get(pid)
                    .is_some_and(|n| n.children == 0 && n.sample == sample)
            })
        };
        let victim = self
            .dead
            .first()
            .map(|&(_, pid)| pid)
            .or_else(|| childless(false))
            .or_else(|| childless(true));
        // Every entry is a childless-or-parent; a tree always has a leaf.
        let victim = victim.or_else(|| self.order.first().map(|&(_, pid)| pid));
        if let Some(pid) = victim {
            self.drop_entry(pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_inherits_sample() {
        let mut t = Pids::new();
        t.insert(10, 1, "/sample/a".into(), true);
        assert!(t.inherits(10));
        assert!(!t.inherits(1));
        t.insert(11, 10, "/bin/sh".into(), t.inherits(10));
        assert!(t.is_sample(11));
        assert!(!t.is_sample(99));
        t.insert(12, 1, "/bin/ls".into(), false);
        assert!(!t.is_sample(12));
        t.set_sample(12);
        assert!(t.is_sample(12));
    }

    #[test]
    fn remove_prunes_and_keeps_parent_lookup() {
        let mut t = Pids::new();
        t.insert(10, 1, "a".into(), true);
        t.insert(11, 10, "b".into(), true);
        t.remove(10);
        // Dead parent with a live child stays so the child's chain is intact.
        assert_eq!(t.parent(11), Some(10));
        assert_eq!(t.parent(10), Some(1));
        t.remove(11);
        // Last child gone: the dead ancestor is pruned too.
        assert_eq!(t.parent(11), None);
        assert_eq!(t.parent(10), None);
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn bounded_tree_drops_dead_leaves() {
        let mut t = Pids::with_cap(4);
        t.insert(1, 0, "init".into(), false);
        t.insert(2, 1, "a".into(), false);
        t.insert(3, 1, "b".into(), false);
        t.insert(4, 1, "c".into(), false);
        t.remove(1); // dead but has live children: lingers
        assert_eq!(t.len(), 4);
        t.insert(5, 2, "d".into(), false);
        assert_eq!(t.len(), 4);
        assert_eq!(t.parent(1), None, "oldest dead entry was dropped");
        assert_eq!(t.parent(5), Some(2));
        // No dead entries left: the oldest childless non-sample entry goes,
        // and a live sample leaf survives while such a candidate exists.
        let mut t = Pids::with_cap(3);
        t.insert(1, 0, "s".into(), true); // oldest, sample leaf
        t.insert(2, 0, "a".into(), false);
        t.insert(3, 0, "b".into(), false);
        t.insert(4, 0, "c".into(), false);
        assert_eq!(t.parent(1), Some(0), "sample leaf kept");
        assert_eq!(t.parent(2), None, "oldest non-sample leaf evicted");
        assert_eq!(t.parent(3), Some(0));
        assert_eq!(t.parent(4), Some(0));
        // All sample leaves: still bounded, oldest goes.
        let mut t = Pids::with_cap(2);
        for pid in 1..=3 {
            t.insert(pid, 0, "s".into(), true);
        }
        assert_eq!(t.len(), 2);
        assert_eq!(t.parent(1), None);
    }
}

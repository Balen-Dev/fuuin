//! The runner's side of the guest channel: what console hooks use to talk
//! to the helper. Slice 2's `GuestHooks` drives it; nothing calls the send
//! path yet.
//!
//! Two locks. [`State`] (connection state, `seen`, events) is only ever
//! held for a few field reads or writes, never across socket IO, so
//! [`GuestHandle::seen`] and friends never wait on a stalled guest. The
//! write half of the connection sits alone behind its own mutex, the only
//! lock held across a write; it serializes lines so they never interleave.
//! Each connection gets a generation number, kept in both, so a send can
//! tell that the connection it checked is the one it writes to.

use super::writer::Counts;
use std::collections::VecDeque;
use std::io::Write;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard};

/// Most `ctl` events held for [`GuestHandle::take_events`].
const MAX_EVENTS: usize = 64;

/// Connection state, shared by the listener thread and handles.
#[derive(Default)]
pub(crate) struct State {
    /// Generation of the current connection; 0 when there is none.
    pub(crate) generation: u64,
    /// The host hello went out on connection `generation`.
    pub(crate) hello_sent: bool,
    /// Last `n` taken per stream.
    pub(crate) seen: Counts,
    /// `shutdown` and `synced` events, oldest first.
    pub(crate) events: VecDeque<String>,
}

impl State {
    pub(crate) fn push_event(&mut self, e: &str) {
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(e.to_string());
    }
}

/// The write half of the current connection.
#[derive(Default)]
pub(crate) struct WriteHalf {
    pub(crate) generation: u64,
    pub(crate) stream: Option<UnixStream>,
}

/// A cloneable handle on the guest channel.
#[derive(Clone, Default)]
pub struct GuestHandle {
    pub(crate) state: Arc<Mutex<State>>,
    pub(crate) out: Arc<Mutex<WriteHalf>>,
}

impl GuestHandle {
    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn out(&self) -> MutexGuard<'_, WriteHalf> {
        self.out.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Installs `stream` as connection `generation`, shutting down the old
    /// one. No IO but the (non-blocking) shutdown.
    pub(crate) fn install(&self, generation: u64, stream: Option<UnixStream>) {
        {
            let mut o = self.out();
            if let Some(old) = o.stream.take() {
                let _ = old.shutdown(Shutdown::Both);
            }
            o.generation = generation;
            o.stream = stream;
        }
        let mut st = self.state();
        st.generation = generation;
        st.hello_sent = false;
    }

    /// Writes one line on connection `generation`; false if that is no
    /// longer the current connection or the write failed.
    pub(crate) fn send_on(&self, generation: u64, line: &str) -> bool {
        let mut b = Vec::with_capacity(line.len() + 1);
        b.extend_from_slice(line.as_bytes());
        b.push(b'\n');
        let mut o = self.out();
        if o.generation != generation {
            return false;
        }
        match o.stream.as_mut() {
            Some(s) => s.write_all(&b).and_then(|()| s.flush()).is_ok(),
            None => false,
        }
    }

    /// Whether a helper is connected and has had the host hello.
    pub fn connected(&self) -> bool {
        let st = self.state();
        st.generation != 0 && st.hello_sent
    }

    /// The last `n` taken per stream.
    pub fn seen(&self) -> Counts {
        self.state().seen
    }

    /// `shutdown` and `synced` events received since the last call.
    pub fn take_events(&self) -> Vec<String> {
        self.state().events.drain(..).collect()
    }

    /// Tells the helper its `shutdown` was seen. False if not sent.
    pub fn ack_shutdown(&self) -> bool {
        self.send_after_hello(r#"{"c":"ack","what":"shutdown"}"#)
    }

    /// Asks the helper to report what it has now (it answers `synced`).
    /// Never sent before the host hello. False if not sent.
    pub fn request_sync(&self) -> bool {
        self.send_after_hello(r#"{"c":"sync"}"#)
    }

    /// Sends on the current connection only if its hello went out. The
    /// generation check in [`GuestHandle::send_on`] stops the line from
    /// reaching a newer connection that has not had its hello yet.
    fn send_after_hello(&self, line: &str) -> bool {
        let generation = {
            let st = self.state();
            if st.generation == 0 || !st.hello_sent {
                return false;
            }
            st.generation
        };
        self.send_on(generation, line)
    }
}

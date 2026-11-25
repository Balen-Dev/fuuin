//! Minimal raw netlink socket: open, bind to multicast groups, send and
//! receive whole datagrams, and walk the `nlmsghdr`s in a received buffer.
//!
//! `struct nlmsghdr` (include/uapi/linux/netlink.h), 16 bytes:
//! `u32 nlmsg_len @0, u16 nlmsg_type @4, u16 nlmsg_flags @6,
//! u32 nlmsg_seq @8, u32 nlmsg_pid @12`.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

/// `sizeof(struct nlmsghdr)`, already 4-aligned.
pub const NLMSG_HDRLEN: usize = 16;
/// `nlmsg_type` values (netlink.h).
pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
/// `nlmsg_flags` bits (netlink.h).
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;

/// `NLMSG_ALIGN`: rounds up to a multiple of four.
pub fn align(len: usize) -> usize {
    (len + 3) & !3
}

/// Frames `payload` in one `nlmsghdr` of type `ty` from `pid`, no flags.
pub fn message(ty: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
    message_with_flags(ty, 0, seq, pid, payload)
}

/// Frames `payload` in one `nlmsghdr` of type `ty` with `flags` from `pid`.
pub fn message_with_flags(ty: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut buf = Vec::with_capacity(align(len));
    buf.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());
    buf.extend_from_slice(payload);
    buf.resize(align(len), 0);
    buf
}

/// The `(nlmsg_type, payload)` of each message in a received datagram.
/// Stops at the first truncated or malformed header.
pub fn messages(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            break;
        }
        let ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        out.push((ty, &buf[off + NLMSG_HDRLEN..off + len]));
        off += align(len);
    }
    out
}

/// Whether a datagram from netlink port `from` (see [`Socket::recv_from`])
/// came from the kernel. A user-space sender needs `CAP_NET_ADMIN` to reach
/// another process's port, but its messages are refused anyway.
pub fn from_kernel(from: u32) -> bool {
    from == 0
}

pub struct Socket {
    fd: OwnedFd,
}

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn sockaddr(pid: u32, groups: u32) -> libc::sockaddr_nl {
    // SAFETY: an all-zero `sockaddr_nl` is valid (it zeroes the padding).
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_pid = pid;
    sa.nl_groups = groups;
    sa
}

const SOCKADDR_NL_LEN: libc::socklen_t =
    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;

impl Socket {
    /// A `SOCK_DGRAM` netlink socket for `protocol` (a `NETLINK_*` value).
    pub fn open(protocol: i32) -> io::Result<Socket> {
        // SAFETY: plain syscall with integer arguments.
        let fd = check(unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                protocol,
            )
        })?;
        // SAFETY: `fd` was just returned by socket(2) and is owned by nobody else.
        Ok(Socket {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    /// Binds with `nl_pid = 0` (the kernel assigns a unique port id, so
    /// several netlink sockets in one process never collide) and joins the
    /// multicast `groups` bitmask.
    pub fn bind(&self, groups: u32) -> io::Result<()> {
        let sa = sockaddr(0, groups);
        // SAFETY: `sa` is a valid `sockaddr_nl` of the stated length.
        check(unsafe {
            libc::bind(
                self.fd.as_raw_fd(),
                (&raw const sa).cast::<libc::sockaddr>(),
                SOCKADDR_NL_LEN,
            )
        })?;
        Ok(())
    }

    /// Asks for a `bytes` receive buffer: `SO_RCVBUFFORCE` (root, ignores
    /// `rmem_max`), falling back to `SO_RCVBUF` (capped at `rmem_max`).
    pub fn set_recv_buffer(&self, bytes: usize) -> io::Result<()> {
        let v = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
        let set = |opt| {
            // SAFETY: `v` is a valid `c_int` of the stated length.
            check(unsafe {
                libc::setsockopt(
                    self.fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&raw const v).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            })
        };
        set(libc::SO_RCVBUFFORCE).or_else(|_| set(libc::SO_RCVBUF))?;
        Ok(())
    }

    /// Bounds each `recv`, so a loop can poll a stop flag.
    pub fn set_recv_timeout(&self, t: Duration) -> io::Result<()> {
        // SAFETY: an all-zero `timeval` is valid.
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        // Both fields are 64-bit on aarch64 musl; the values are small.
        tv.tv_sec = t.as_secs().min(i32::MAX as u64) as _;
        tv.tv_usec = t.subsec_micros() as _;
        // SAFETY: `tv` is a valid `timeval` of the stated length.
        check(unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        })?;
        Ok(())
    }

    /// Sends one datagram to the kernel (`nl_pid = 0`).
    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        let sa = sockaddr(0, 0);
        // SAFETY: `buf` is valid for `buf.len()` bytes; `sa` as in `bind`.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
                (&raw const sa).cast::<libc::sockaddr>(),
                SOCKADDR_NL_LEN,
            )
        };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }

    /// Receives one datagram into `buf`, with the sender's port id
    /// (`nl_pid`): 0 is the kernel, anything else a user-space socket.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, u32)> {
        let mut sa = sockaddr(0, 0);
        let mut len = SOCKADDR_NL_LEN;
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes; `sa` is a
        // writable `sockaddr_nl` of `len` bytes.
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
                (&raw mut sa).cast::<libc::sockaddr>(),
                &raw mut len,
            )
        };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        // A sender address the kernel did not fill as netlink is not trusted
        // as the kernel's.
        let from = if len >= SOCKADDR_NL_LEN && i32::from(sa.nl_family) == libc::AF_NETLINK {
            sa.nl_pid
        } else {
            u32::MAX
        };
        Ok((n, from))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_rounds_up_to_four() {
        assert_eq!(align(0), 0);
        assert_eq!(align(1), 4);
        assert_eq!(align(4), 4);
        assert_eq!(align(5), 8);
        assert_eq!(align(37), 40);
    }

    #[test]
    fn recv_from_reports_the_kernel_as_port_zero() {
        // A route dump request needs no privilege; its reply comes from the
        // kernel, so the sender's port id is 0.
        let Ok(sock) = Socket::open(libc::NETLINK_ROUTE) else {
            return; // no netlink in this sandbox
        };
        sock.bind(0).unwrap();
        sock.set_recv_timeout(Duration::from_secs(2)).unwrap();
        // RTM_GETLINK (18) with NLM_F_DUMP, a zeroed struct rtgenmsg + pad.
        let msg = message_with_flags(18, NLM_F_REQUEST | 0x300, 1, 0, &[0u8; 4]);
        sock.send(&msg).unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let (n, from) = sock.recv_from(&mut buf).unwrap();
        assert!(n > 0);
        assert_eq!(from, 0, "the kernel's port id");
    }

    #[test]
    fn framed_messages_walk_back_out() {
        let mut buf = message(NLMSG_DONE, 7, 42, b"abcde");
        assert_eq!(buf.len(), 24, "16-byte header + 5, padded to 4");
        buf.extend(message(NLMSG_NOOP, 8, 42, b""));
        buf.extend_from_slice(&[0xff; 6]); // a truncated trailing header
        let got = messages(&buf);
        assert_eq!(
            got,
            vec![(NLMSG_DONE, &b"abcde"[..]), (NLMSG_NOOP, &b""[..])]
        );
    }
}

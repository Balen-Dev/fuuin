//! `fuuin __kernel-symbols <out>`: produces the kernel map artifact.
//!
//! Boots the pinned guest once (no network, no evidence, no memory check)
//! with a zero-filled scratch image as `/dev/vdc`, drives its serial
//! console with a fixed script (become root, dump `/proc/iomem` and
//! `/proc/kallsyms` into the scratch drive, power off), then reads the
//! scratch image back up to the first NUL, validates it with
//! [`KernelMap::parse`], and writes it to `<out>`.

use super::evidence::memory::symbols::KernelMap;
use super::{Console, RunOpts, Scratch, install_stop_handlers, session_main};
use crate::cli::{MemoryCheck, NetChoice};
use crate::ui::error_panel;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Size of the scratch image the guest writes the dump into.
pub const SCRATCH_BYTES: u64 = 64 * 1024 * 1024;
/// Bound on every wait of the console script.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(120);
/// A prompt counts once the console has been quiet this long after it, so
/// a prompt-like fragment inside a longer echo is not mistaken for one.
const PROMPT_SETTLE: Duration = Duration::from_millis(500);
/// How much of the console output a failure shows.
const TAIL_BYTES: usize = 2000;
/// How much console output the driver keeps; older bytes are dropped.
const KEEP_BYTES: usize = 64 * 1024;

/// Run as root in the guest: both files into the scratch drive, ended by a
/// NUL so the host knows where the dump stops.
pub const DUMP_COMMAND: &str = "( echo '# iomem'; cat /proc/iomem; echo '# kallsyms'; \
     cat /proc/kallsyms; printf '\\0' ) > /dev/vdc\r";

/// One step of the console script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Wait until this text appears in the output after the previous step.
    Expect(&'static str),
    /// Wait until the current last line ends with this prompt and the
    /// console then stays quiet for a moment.
    Prompt(&'static str),
    /// Type these bytes.
    Send(&'static str),
    /// Type the root password and Enter (kept out of the table).
    SendPassword,
    /// Wait for the console to close: Firecracker exited.
    Eof,
}

/// The console script, in order.
pub fn console_script() -> Vec<Step> {
    use Step::*;
    vec![
        Expect("login:"),
        Expect("(automatic login)"),
        Prompt("$ "),
        Send("su -\r"),
        Expect("Password:"),
        SendPassword,
        Prompt("# "),
        Send(DUMP_COMMAND),
        Prompt("# "),
        Send("poweroff\r"),
        Eof,
    ]
}

/// The dump up to its terminating NUL, parsed. Errors when there is no NUL
/// (the dump never finished), the text is not a valid kernel map, or the
/// guest hid its kernel addresses (an all-zero `_stext`).
pub fn symbol_dump(buf: &[u8]) -> Result<(String, KernelMap), String> {
    let end = buf
        .iter()
        .position(|&b| b == 0)
        .ok_or("the scratch drive holds no terminating NUL: the dump did not finish")?;
    let text = std::str::from_utf8(&buf[..end])
        .map_err(|e| format!("the dump is not UTF-8 text: {e}"))?
        .to_string();
    if !has_real_stext_address(&text) {
        return Err(
            "the kernel map's _stext address is missing or zero: the guest hid its \
             kernel addresses (kptr_restrict)"
                .to_string(),
        );
    }
    let map = KernelMap::parse(&text)?;
    Ok((text, map))
}

/// Whether the `# kallsyms` section gives `_stext` a non-zero address.
fn has_real_stext_address(text: &str) -> bool {
    let mut in_kallsyms = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(h) = line.strip_prefix('#') {
            in_kallsyms = h.trim() == "kallsyms";
            continue;
        }
        let mut f = line.split_whitespace();
        if in_kallsyms && let (Some(addr), Some(_), Some("_stext")) = (f.next(), f.next(), f.next())
        {
            return u64::from_str_radix(addr, 16).is_ok_and(|a| a != 0);
        }
    }
    false
}

/// Whether the last line of `out` (escape sequences removed) ends with
/// `prompt`.
pub fn prompt_at_end(out: &[u8], prompt: &str) -> bool {
    let text = String::from_utf8_lossy(out);
    let plain = ::console::strip_ansi_codes(&text);
    plain
        .rsplit(['\n', '\r'])
        .next()
        .is_some_and(|last| last.ends_with(prompt))
}

/// Runs `steps` against the guest console: `input` is what the guest
/// reads, `rx` delivers what it writes (a closed channel is end of file).
/// Every step is bounded by `timeout`, even while the guest keeps writing.
/// `out` holds the last [`KEEP_BYTES`] received.
#[allow(clippy::too_many_arguments)]
fn drive(
    steps: &[Step],
    password: &str,
    input: &mut dyn Write,
    rx: &Receiver<Vec<u8>>,
    out: &mut Vec<u8>,
    timeout: Duration,
    settle: Duration,
    stop: &AtomicBool,
) -> Result<(), String> {
    let recv = |wait: Duration| recv_or_stop(rx, wait, stop);
    let mut cursor = 0;
    for step in steps {
        let deadline = Instant::now() + timeout;
        let timed_out = || {
            format!(
                "timed out after {} s waiting for {step:?}",
                timeout.as_secs()
            )
        };
        let left = || deadline.saturating_duration_since(Instant::now());
        match *step {
            Step::Expect(text) => loop {
                if let Some(i) = find(&out[cursor..], text.as_bytes()) {
                    cursor += i + text.len();
                    break;
                }
                if left().is_zero() {
                    return Err(timed_out());
                }
                match recv(left())? {
                    Got::Data(b) => keep(out, &mut cursor, &b),
                    Got::Timeout => return Err(timed_out()),
                    Got::Closed => {
                        return Err(format!("the console closed while waiting for {step:?}"));
                    }
                }
            },
            Step::Prompt(prompt) => loop {
                if left().is_zero() {
                    return Err(timed_out());
                }
                let ready = prompt_at_end(&out[cursor..], prompt);
                let wait = if ready { settle.min(left()) } else { left() };
                match recv(wait)? {
                    Got::Data(b) => keep(out, &mut cursor, &b),
                    Got::Timeout if ready => {
                        cursor = out.len();
                        break;
                    }
                    Got::Timeout => return Err(timed_out()),
                    Got::Closed => {
                        return Err(format!("the console closed while waiting for {step:?}"));
                    }
                }
            },
            Step::Send(text) => {
                send(input, text.as_bytes())?;
                cursor = out.len();
            }
            Step::SendPassword => {
                send(input, format!("{password}\r").as_bytes())?;
                cursor = out.len();
            }
            Step::Eof => loop {
                if left().is_zero() {
                    return Err(timed_out());
                }
                match recv(left())? {
                    Got::Data(b) => keep(out, &mut cursor, &b),
                    Got::Timeout => return Err(timed_out()),
                    Got::Closed => break,
                }
            },
        }
    }
    Ok(())
}

/// Appends `b` to `out`, then drops the oldest bytes beyond
/// [`KEEP_BYTES`], moving `cursor` with them.
fn keep(out: &mut Vec<u8>, cursor: &mut usize, b: &[u8]) {
    out.extend_from_slice(b);
    let excess = out.len().saturating_sub(KEEP_BYTES);
    if excess > 0 {
        out.drain(..excess);
        *cursor = cursor.saturating_sub(excess);
    }
}

/// What one bounded wait on the console gave.
enum Got {
    Data(Vec<u8>),
    Timeout,
    Closed,
}

/// `rx.recv_timeout(wait)` in short slices, so a raised stop flag (a signal)
/// ends the script promptly instead of after the step's whole timeout.
fn recv_or_stop(rx: &Receiver<Vec<u8>>, wait: Duration, stop: &AtomicBool) -> Result<Got, String> {
    let deadline = Instant::now() + wait;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Err("interrupted".to_string());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left.min(Duration::from_millis(100))) {
            Ok(b) => return Ok(Got::Data(b)),
            Err(RecvTimeoutError::Disconnected) => return Ok(Got::Closed),
            Err(RecvTimeoutError::Timeout) if left.is_zero() => return Ok(Got::Timeout),
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

fn send(input: &mut dyn Write, bytes: &[u8]) -> Result<(), String> {
    input
        .write_all(bytes)
        .and_then(|()| input.flush())
        .map_err(|e| format!("could not write to the guest console: {e}"))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The last [`TAIL_BYTES`] of the console output as plain lines, with
/// every occurrence of `password` replaced by `***` first (whether or not
/// the guest echoed it).
fn tail(out: &[u8], password: &str) -> String {
    let masked = mask(out, password.as_bytes());
    let start = masked.len().saturating_sub(TAIL_BYTES);
    let text = String::from_utf8_lossy(&masked[start..]);
    let plain = ::console::strip_ansi_codes(&text);
    plain
        .split('\n')
        .map(|l| crate::ui::report::sanitize(l.trim_end_matches('\r')))
        .collect::<Vec<_>>()
        .join("\n")
}

fn mask(out: &[u8], secret: &[u8]) -> Vec<u8> {
    if secret.is_empty() {
        return out.to_vec();
    }
    let mut v = Vec::with_capacity(out.len());
    let mut i = 0;
    while i < out.len() {
        if out[i..].starts_with(secret) {
            v.extend_from_slice(b"***");
            i += secret.len();
        } else {
            v.push(out[i]);
            i += 1;
        }
    }
    v
}

/// The console driver for [`Console::Piped`]: a reader thread feeds the
/// script; the outcome lands in `result`. On failure the stop flag is
/// raised, so the runner kills Firecracker instead of waiting for it.
fn piped_driver(
    password: String,
    result: Arc<Mutex<Option<Result<(), String>>>>,
    stop: &'static AtomicBool,
) -> Box<dyn FnOnce(ChildStdin, ChildStdout) + Send> {
    Box::new(move |mut stdin, mut stdout| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
        let mut out = Vec::new();
        let r = drive(
            &console_script(),
            &password,
            &mut stdin,
            &rx,
            &mut out,
            STEP_TIMEOUT,
            PROMPT_SETTLE,
            stop,
        )
        .map_err(|e| format!("{e}\nLast console output:\n{}", tail(&out, &password)));
        if r.is_err() {
            stop.store(true, Ordering::SeqCst);
        }
        if let Ok(mut slot) = result.lock() {
            *slot = Some(r);
        }
    })
}

/// Writes `text` to `out` (0644), replacing a file there but never
/// following a symlink.
fn write_artifact(out: &Path, text: &str) -> io::Result<()> {
    match fs::remove_file(out) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(out)?;
    f.write_all(text.as_bytes())?;
    f.set_permissions(fs::Permissions::from_mode(0o644))?;
    f.sync_all()
}

fn fail(msg: impl AsRef<str>, what_to_do: &str) -> ExitCode {
    error_panel(msg, what_to_do);
    ExitCode::FAILURE
}

/// Entry point of `fuuin __kernel-symbols <out>`.
pub fn run_cli(args: &[String]) -> ExitCode {
    // SAFETY: this is the first thing the `__kernel-symbols` entry does,
    // before any thread is started (main has only parsed arguments), so no
    // other thread can be reading the environment.
    unsafe { super::pin_system_path() };
    let [out] = args else {
        eprintln!("usage: fuuin __kernel-symbols <out-path>");
        return ExitCode::from(2);
    };
    let out = PathBuf::from(out);
    // SAFETY: geteuid has no preconditions and cannot fail.
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return fail(
            "__kernel-symbols boots the guest and must run as root on Linux",
            if cfg!(target_os = "macos") {
                "Run it inside the Lima VM with sudo (guest/make-kernel-symbols.sh)."
            } else {
                "Run it with sudo (guest/make-kernel-symbols-x86.sh on x86_64)."
            },
        );
    }
    let sample =
        std::env::temp_dir().join(format!("fuuin-ksyms-{}.txt", crate::persona::random_hex(8)));
    if let Err(e) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&sample)
        .and_then(|mut f| f.write_all(b"placeholder\n"))
    {
        return fail(
            format!("could not create the placeholder sample: {e}"),
            "Check that the temporary directory is writable.",
        );
    }
    let code = produce(&out, &sample);
    let _ = fs::remove_file(&sample);
    code
}

fn produce(out: &Path, sample: &Path) -> ExitCode {
    let password = crate::persona::random_hex(24);
    let opts = RunOpts {
        sample: sample.to_path_buf(),
        net: NetChoice::Off,
        user: None,
        hostname: None,
        lived_in: false,
        cpus: 2,
        mem_mib: 1024,
        disk_gib: 4,
        verbose: false,
        memory_check: MemoryCheck::Off,
        evidence: None,
        cache_dir: None,
    };
    let stop = install_stop_handlers();
    let result = Arc::new(Mutex::new(None));
    let console = Console::Piped(piped_driver(password.clone(), result.clone(), stop));
    let mut scratch = Scratch {
        size: SCRATCH_BYTES,
        contents: None,
    };
    let session = session_main(
        opts,
        Some(password),
        console,
        stop,
        true,
        Some(&mut scratch),
    );
    if session.is_err() {
        // The failed step already said why.
        return ExitCode::FAILURE;
    }
    let driven = result.lock().ok().and_then(|mut r| r.take());
    match driven {
        Some(Ok(())) => {}
        Some(Err(e)) => {
            return fail(
                format!("the console script failed: {e}"),
                "Check that the pinned guest boots with `fuuin --sandbox`, then run again.",
            );
        }
        None => {
            return fail(
                "the console script did not run",
                "Firecracker gave no console pipes; run again.",
            );
        }
    }
    let Some(bytes) = scratch.contents else {
        return fail(
            "the scratch drive could not be read back",
            "Run again; the session was torn down.",
        );
    };
    let text = match symbol_dump(&bytes) {
        Ok((text, _)) => text,
        Err(e) => {
            return fail(
                format!("the kernel map is not usable: {e}"),
                "Check the guest's /proc/kallsyms as root, then run again.",
            );
        }
    };
    if let Err(e) = write_artifact(out, &text) {
        return fail(
            format!("could not write {}: {e}", out.display()),
            "Pass a writable output path.",
        );
    }
    let sha = crate::hash::sha256_reader(text.as_bytes());
    match sha {
        Ok(sha) => {
            println!("{sha}  {}", text.len());
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("could not hash the map: {e}"), "Run again."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = "# iomem\n\
80000000-801fffff : System RAM\n\
  80200000-813bffff : Kernel code\n\
  813c0000-8169ffff : Kernel rodata\n\
  816a0000-8185ffff : Kernel data\n\
  81860000-818fffff : Kernel bss\n\
# kallsyms\n\
ffff800008010000 T _text\n\
ffff800008010000 T _stext\n\
ffff800008010040 t foo\n";

    #[test]
    fn symbol_dump_is_cut_at_nul_and_validated() {
        let mut buf = MAP.as_bytes().to_vec();
        buf.push(0);
        buf.extend_from_slice(b"junk after the end \xff\xfe # iomem\n");
        buf.resize(buf.len() + 4096, 0);
        let (text, map) = symbol_dump(&buf).unwrap();
        assert_eq!(text, MAP);
        assert_eq!(map.describe(0x8020_0040), "foo+0x0");
        // No terminating NUL: the dump did not finish.
        assert!(symbol_dump(MAP.as_bytes()).unwrap_err().contains("NUL"));
        // A map the parser rejects.
        let mut bad = MAP.replace("Kernel data", "Other").into_bytes();
        bad.push(0);
        assert!(symbol_dump(&bad).unwrap_err().contains("Kernel data"));
        // Hidden addresses (kptr_restrict): all zero.
        let mut hidden = MAP
            .replace("ffff800008010000", "0000000000000000")
            .replace("ffff800008010040", "0000000000000000")
            .into_bytes();
        hidden.push(0);
        assert!(symbol_dump(&hidden).unwrap_err().contains("_stext"));
        // Nothing written at all.
        assert!(symbol_dump(&[0u8; 4096]).is_err());
    }

    #[test]
    fn prompt_is_the_end_of_the_last_line() {
        assert!(prompt_at_end(b"motd\r\n\x1b[?2004hweb-3:~$ ", "$ "));
        assert!(prompt_at_end(b"\x1b[?2004l\r\x1b[?2004hweb-3:~# ", "# "));
        assert!(!prompt_at_end(b"web-3:~# \r\n", "# "));
        // The echo of the dump command, cut inside `'# iomem'`, is a prompt
        // by shape alone; the settle time is what rejects it.
        assert!(!prompt_at_end(b"web-3:~# ( echo '# iomem'; cat\r\n", "# "));
    }

    /// A guest that answers each typed line with the next reply, and
    /// closes its console after the last one.
    struct FakeGuest {
        typed: Vec<u8>,
        tx: Option<mpsc::Sender<Vec<u8>>>,
        replies: std::collections::VecDeque<&'static [u8]>,
    }

    impl Write for FakeGuest {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.typed.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if let (Some(r), Some(tx)) = (self.replies.pop_front(), &self.tx) {
                tx.send(r.to_vec()).unwrap();
            }
            if self.replies.is_empty() {
                self.tx = None;
            }
            Ok(())
        }
    }

    #[test]
    fn driver_follows_the_script() {
        let (tx, rx) = mpsc::channel();
        tx.send(b"\r\nweb-3 login: bob (automatic login)\r\n\r\nWelcome\r\n".to_vec())
            .unwrap();
        tx.send(b"\x1b[?2004hweb-3:~$ ".to_vec()).unwrap();
        let mut guest = FakeGuest {
            typed: Vec::new(),
            tx: Some(tx),
            replies: [
                &b"su -\r\nPassword: "[..],
                b"\r\n\x1b[?2004hweb-3:~# ",
                // The echo of the dump command, then the prompt.
                b"\x1b[?2004l\r( echo '# iomem'; cat /proc/iomem; echo '# kallsyms'; \
                  cat /proc/kallsyms; printf '\\0' ) > /dev/vdc\r\n\x1b[?2004hweb-3:~# ",
                b"poweroff\r\n",
            ]
            .into(),
        };
        let mut out = Vec::new();
        drive(
            &console_script(),
            "s3cret",
            &mut guest,
            &rx,
            &mut out,
            Duration::from_secs(5),
            Duration::from_millis(20),
            &AtomicBool::new(false),
        )
        .unwrap();
        let typed = String::from_utf8(guest.typed).unwrap();
        assert_eq!(typed, format!("su -\rs3cret\r{DUMP_COMMAND}poweroff\r"));
        assert!(!String::from_utf8_lossy(&out).contains("s3cret"));
    }

    #[test]
    fn tail_masks_an_echoed_password_and_keeps_lines() {
        let out = b"Password: s3cret\r\nsu: Authentication failure\r\n\x1b[1mweb-3:~$ s3cr";
        let t = tail(out, "s3cret");
        assert!(t.contains("***"), "{t}");
        assert!(!t.contains("s3cret"), "{t}");
        assert_eq!(
            t.lines().collect::<Vec<_>>(),
            [
                "Password: ***",
                "su: Authentication failure",
                "web-3:~$ s3cr"
            ]
        );
        // The driver's own error carries the masked tail.
        let (tx, rx) = mpsc::channel();
        tx.send(b"x login: u (automatic login)\r\nx:~$ ".to_vec())
            .unwrap();
        let mut guest = FakeGuest {
            typed: Vec::new(),
            tx: Some(tx),
            // The guest echoes the password instead of hiding it.
            replies: [&b"su -\r\nPassword: "[..], b"s3cret\r\nsu: denied\r\n", b""].into(),
        };
        let mut out = Vec::new();
        let e = drive(
            &console_script(),
            "s3cret",
            &mut guest,
            &rx,
            &mut out,
            Duration::from_millis(300),
            Duration::from_millis(20),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        let shown = format!("{e}\n{}", tail(&out, "s3cret"));
        assert!(
            shown.contains("Password: ***") && !shown.contains("s3cret"),
            "{shown}"
        );
    }

    #[test]
    fn deadline_holds_while_the_guest_keeps_writing() {
        let (tx, rx) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                if tx.send(vec![b'.'; 1024]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let start = Instant::now();
        let mut out = Vec::new();
        let e = drive(
            &console_script(),
            "pw",
            &mut Vec::new(),
            &rx,
            &mut out,
            Duration::from_millis(200),
            Duration::from_millis(10),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert!(out.len() <= KEEP_BYTES, "{}", out.len());
        drop(rx);
        writer.join().unwrap();
    }

    #[test]
    fn kept_output_is_capped_and_cursor_follows() {
        let mut out = vec![b'a'; KEEP_BYTES - 10];
        let mut cursor = KEEP_BYTES - 20;
        keep(&mut out, &mut cursor, &[b'b'; 30]);
        assert_eq!(out.len(), KEEP_BYTES);
        assert_eq!(cursor, KEEP_BYTES - 40);
        assert_eq!(&out[KEEP_BYTES - 30..], &[b'b'; 30][..]);
        let mut c = 5;
        keep(&mut out, &mut c, &vec![b'c'; KEEP_BYTES * 2]);
        assert_eq!((out.len(), c), (KEEP_BYTES, 0));
    }

    #[test]
    fn driver_times_out_with_the_step_named() {
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        tx.send(b"booting...\r\n".to_vec()).unwrap();
        let mut out = Vec::new();
        let e = drive(
            &console_script(),
            "pw",
            &mut Vec::new(),
            &rx,
            &mut out,
            Duration::from_millis(50),
            Duration::from_millis(10),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(e.contains("timed out") && e.contains("login:"), "{e}");
        drop(tx);
        // A console that closes early is an error, not a success.
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        drop(tx);
        let e = drive(
            &console_script(),
            "pw",
            &mut Vec::new(),
            &rx,
            &mut Vec::new(),
            Duration::from_secs(5),
            Duration::from_millis(10),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(e.contains("closed"), "{e}");
        // A raised stop flag ends a wait long before its timeout.
        let (_tx, rx) = mpsc::channel::<Vec<u8>>();
        let start = Instant::now();
        let e = drive(
            &console_script(),
            "pw",
            &mut Vec::new(),
            &rx,
            &mut Vec::new(),
            Duration::from_secs(60),
            Duration::from_millis(10),
            &AtomicBool::new(true),
        )
        .unwrap_err();
        assert!(e.contains("interrupted"), "{e}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn console_script_steps() {
        use Step::*;
        assert_eq!(
            console_script(),
            vec![
                Expect("login:"),
                Expect("(automatic login)"),
                Prompt("$ "),
                Send("su -\r"),
                Expect("Password:"),
                SendPassword,
                Prompt("# "),
                Send(DUMP_COMMAND),
                Prompt("# "),
                Send("poweroff\r"),
                Eof,
            ]
        );
        assert_eq!(
            DUMP_COMMAND,
            "( echo '# iomem'; cat /proc/iomem; echo '# kallsyms'; cat /proc/kallsyms; \
             printf '\\0' ) > /dev/vdc\r"
        );
        assert_eq!(STEP_TIMEOUT, std::time::Duration::from_secs(120));
        assert_eq!(SCRATCH_BYTES, 64 * 1024 * 1024);
    }
}

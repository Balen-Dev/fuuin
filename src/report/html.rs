//! The report page: the evidence embedded as one JSON object in a fixed
//! template.

use crate::report::folder::{Folder, Lines};
use crate::report::signs::{
    HOUSEKEEPING, is_local_destination, last_checkpoint_index, sample_ran_by,
};
use crate::report::summary::ReportJson;
use crate::ui::report::sanitize;
use serde_json::{Map, Value, json};

/// The page, with [`PLACEHOLDER`] where the data object goes.
pub const TEMPLATE: &str = include_str!("template.html");
/// The marker inside the template's data script that the JSON replaces.
pub const PLACEHOLDER: &str = "/*__FUUIN_DATA__*/";
/// The marker in the template's Content-Security-Policy that the base64
/// SHA-256 of the page's one executable script replaces.
pub const SCRIPT_HASH_PLACEHOLDER: &str = "__FUUIN_SCRIPT_SHA256__";
/// The opening tag of the executable script. The data block opens with
/// `<script id=...>`, so it never matches this.
const APP_SCRIPT_OPEN: &str = "<script>";

/// The text of the template's executable inline script: everything between
/// `<script>` and the next `</script>`, which is exactly what a browser
/// hashes to check a CSP `'sha256-...'` source.
pub fn app_script(template: &str) -> Option<&str> {
    let start = template.find(APP_SCRIPT_OPEN)? + APP_SCRIPT_OPEN.len();
    let len = template[start..].find("</script>")?;
    Some(&template[start..start + len])
}

/// Standard base64 with padding, as CSP hash sources are written.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The base64 SHA-256 of the template's executable script, for its CSP.
/// Pinning the script by hash in place of `'unsafe-inline'` means that if
/// guest data ever escaped the JSON block into markup, a script it injects
/// would still not run. The data block is `application/json`, which the
/// browser never executes, so it needs no hash and can change per report.
pub fn script_hash() -> &'static str {
    use sha2::{Digest, Sha256};
    static HASH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let script = app_script(TEMPLATE).expect("the template has an inline script");
        base64(&Sha256::digest(script.as_bytes()))
    });
    &HASH
}

/// `json` with `<`, `>`, `&`, U+2028 and U+2029 written as `\u` escapes,
/// so it can sit inside a `<script>` element without closing it or
/// opening a comment. The result is still JSON with the same strings.
pub fn escape_for_script(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Replaces every string in `v`, object keys included, with its
/// sanitised form (control and bidi characters as U+FFFD).
pub fn sanitize_value(v: &mut Value) {
    match v {
        Value::String(s) => *s = sanitize(s),
        Value::Array(items) => items.iter_mut().for_each(sanitize_value),
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut item) in old {
                sanitize_value(&mut item);
                map.insert(sanitize(&k), item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// At most this many rows of `connections.json.connections` are embedded.
pub const MAX_CONNECTIONS: usize = 5_000;
/// At most this many rows of `dns.json.queries` are embedded.
pub const MAX_DNS: usize = 5_000;
/// At most this many rows of `filesystem.json.changes` are embedded.
pub const MAX_CHANGES: usize = 20_000;
/// At most this many lines of `commands.jsonl` are embedded.
pub const MAX_COMMANDS: usize = 20_000;
/// At most this many `findings` and `data_pages` per memory checkpoint are
/// embedded.
pub const MAX_MEMORY_ROWS: usize = 500;

/// At most this many rows of each guest trace (`processes.jsonl`,
/// `file_events.jsonl`, `syscalls.jsonl`) are embedded.
pub const MAX_TRACE_ROWS: usize = 20_000;
/// At most this many bytes of serialised rows of each guest trace are
/// embedded: the guest writes the rows, so a row cap alone would let a
/// hostile sample make the page unopenable with long argument lists.
pub const MAX_TRACE_BYTES: usize = 16 << 20;

/// A guest trace cut for the page.
struct Trace {
    /// The kept rows (`null` for an absent file).
    rows: Value,
    /// How many rows were left out.
    cut: usize,
    /// How many of those were sample-tree rows.
    cut_sample: usize,
    /// Whether [`MAX_TRACE_BYTES`] did the cutting, not [`MAX_TRACE_ROWS`].
    by_bytes: bool,
}

/// What is left of the row and byte caps while a trace is cut.
struct Room {
    rows: usize,
    bytes: usize,
    by_bytes: bool,
}

impl Room {
    fn new() -> Self {
        Room {
            rows: MAX_TRACE_ROWS,
            bytes: MAX_TRACE_BYTES,
            by_bytes: false,
        }
    }

    /// Takes `row` if it fits both caps; the first row that does not fit
    /// closes the trace, so the kept rows are always a prefix.
    fn take(&mut self, row: &Value) -> bool {
        if self.rows == 0 {
            return false;
        }
        let size = row.to_string().len();
        if size > self.bytes {
            self.by_bytes = true;
            self.rows = 0;
            return false;
        }
        self.rows -= 1;
        self.bytes -= size;
        true
    }
}

/// A copy of `v` with its array `key` cut to the first `max` rows, and how
/// many rows were cut. Only the kept rows are copied; `null` stays `null`.
fn cap_rows(v: Option<&Value>, key: &str, max: usize) -> (Value, usize) {
    let Some(Value::Object(obj)) = v else {
        return (v.cloned().unwrap_or(Value::Null), 0);
    };
    let mut cut = 0;
    let mut out = Map::new();
    for (k, item) in obj {
        let item = match item.as_array() {
            Some(rows) if k == key => {
                cut = rows.len().saturating_sub(max);
                Value::Array(rows[..rows.len() - cut].to_vec())
            }
            _ => item.clone(),
        };
        out.insert(k.clone(), item);
    }
    (Value::Object(out), cut)
}

/// A copy of `memory.json` with each checkpoint's `findings` and
/// `data_pages` cut to [`MAX_MEMORY_ROWS`], and how many findings were cut
/// over all checkpoints.
fn cap_memory(mem: Option<&Value>) -> (Value, usize) {
    let mut out = mem.cloned().unwrap_or(Value::Null);
    let mut cut = 0;
    let cps = out.get_mut("checkpoints").and_then(Value::as_array_mut);
    for cp in cps.into_iter().flatten() {
        for key in ["findings", "data_pages"] {
            if let Some(rows) = cp.get_mut(key).and_then(Value::as_array_mut) {
                if key == "findings" {
                    cut += rows.len().saturating_sub(MAX_MEMORY_ROWS);
                }
                rows.truncate(MAX_MEMORY_ROWS);
            }
        }
    }
    (out, cut)
}

/// The rows of a guest trace kept for the page, within [`MAX_TRACE_ROWS`]
/// and [`MAX_TRACE_BYTES`]. With `sample_first` the sample-tree rows
/// (`"sample": true`) are kept before the rest, then the kept rows are
/// put back in `n` order (rows without a numeric `n` last); without it
/// the first rows are kept. `None` stays `null`.
fn cap_trace(lines: Option<&Lines>, sample_first: bool) -> Trace {
    let Some(lines) = lines else {
        return Trace {
            rows: Value::Null,
            cut: 0,
            cut_sample: 0,
            by_bytes: false,
        };
    };
    let rows = &lines.rows;
    let mut room = Room::new();
    let is_sample = |row: &&Value| row.get("sample") == Some(&Value::Bool(true));
    let mut kept: Vec<&Value> = Vec::new();
    let mut cut_sample = 0;
    if sample_first {
        let sample = rows.iter().filter(is_sample);
        for row in sample {
            if room.take(row) {
                kept.push(row);
            } else {
                cut_sample += 1;
            }
        }
    }
    let rest = rows.iter().filter(|row| !sample_first || !is_sample(row));
    kept.extend(rest.take_while(|row| room.take(row)));
    if sample_first {
        kept.sort_by_key(|row| {
            let n = row.get("n").and_then(Value::as_u64);
            (n.is_none(), n)
        });
    }
    Trace {
        rows: json!(kept),
        cut: rows.len() - kept.len(),
        cut_sample,
        by_bytes: room.by_bytes,
    }
}

/// The object the page renders from; absent files are `null`. Every
/// string is sanitised except the console text, which `clean_console`
/// already cleaned and which keeps its newlines and tabs.
///
/// Large tables are cut to their first rows (`MAX_*`), with the number cut
/// in `cut`; the guest traces keep sample-tree rows first, count the
/// sample-tree rows they still cut in `cut_sample`, and say in
/// `cut_by_bytes` when the byte budget rather than the row cap did it.
/// Scoring has already read every row. What the page would otherwise decide is decided here:
/// each connection's `inside` (from [`is_local_destination`]) and
/// `memory_last`, the index of the last checkpoint that was not skipped.
pub fn data_object(f: &Folder, r: &ReportJson) -> Value {
    let (mut connections, cut_conns) =
        cap_rows(f.connections.as_ref(), "connections", MAX_CONNECTIONS);
    let rows = connections
        .get_mut("connections")
        .and_then(Value::as_array_mut);
    for c in rows.into_iter().flatten().filter_map(Value::as_object_mut) {
        let inside = is_local_destination(c.get("dst").and_then(Value::as_str).unwrap_or(""));
        c.insert("inside".to_string(), json!(inside));
    }
    let (dns, cut_dns) = cap_rows(f.dns.as_ref(), "queries", MAX_DNS);
    let (filesystem, cut_fs) = cap_rows(f.filesystem.as_ref(), "changes", MAX_CHANGES);
    let (memory, cut_findings) = cap_memory(f.memory.as_ref());
    let (commands, cut_cmds) = match &f.commands {
        Some(lines) => {
            let keep = lines.len().min(MAX_COMMANDS);
            (json!(lines[..keep]), lines.len() - keep)
        }
        None => (Value::Null, 0),
    };
    let processes = cap_trace(f.processes.as_ref(), true);
    let file_events = cap_trace(f.file_events.as_ref(), true);
    let syscalls = cap_trace(f.syscalls.as_ref(), false);
    let mut data = json!({
        "report": r,
        "meta": f.meta,
        "virustotal": f.virustotal,
        "memory": memory,
        "memory_last": f.memory.as_ref().and_then(last_checkpoint_index),
        "filesystem": filesystem,
        "connections": connections,
        "dns": dns,
        "commands": commands,
        "console": f.console,
        "files": f.files,
        "housekeeping": HOUSEKEEPING,
        "guest": f.guest,
        "processes": processes.rows,
        "file_events": file_events.rows,
        "syscalls": syscalls.rows,
        "kallsyms": f.kallsyms,
        "helper": f.helper,
        "sample_ran_by": sample_ran_by(f),
        "cut": {
            "connections": cut_conns,
            "dns": cut_dns,
            "filesystem": cut_fs,
            "commands": cut_cmds,
            "memory_findings": cut_findings,
            "processes": processes.cut,
            "file_events": file_events.cut,
            "syscalls": syscalls.cut,
        },
        "cut_sample": {
            "processes": processes.cut_sample,
            "file_events": file_events.cut_sample,
        },
        "cut_by_bytes": {
            "processes": processes.by_bytes,
            "file_events": file_events.by_bytes,
            "syscalls": syscalls.by_bytes,
        },
        "trace_budget_mib": MAX_TRACE_BYTES >> 20,
    });
    sanitize_value(&mut data);
    if let Some(c) = &f.console {
        data["console"]["text"] = Value::String(c.text.clone());
    }
    data
}

/// The page for `f` and its report `r`.
pub fn render_html(f: &Folder, r: &ReportJson) -> String {
    let json = data_object(f, r).to_string();
    // The hash goes in first, so the data inserted after it is never
    // searched for the hash marker.
    TEMPLATE
        .replacen(SCRIPT_HASH_PLACEHOLDER, script_hash(), 1)
        .replacen(PLACEHOLDER, &escape_for_script(&json), 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use crate::report::folder::read_folder;
    use crate::report::summary::build;
    use std::fs;

    const DATA_OPEN: &str = r#"<script id="fuuin-data" type="application/json">"#;

    #[test]
    fn escape_blocks_every_breakout() {
        let s =
            escape_for_script(r#"{"a":"</script><!-- "}"#.replace("\\u2028", "\u{2028}").as_str());
        assert!(!s.contains('<') && !s.contains('>') && !s.contains('&'));
        assert!(!s.contains('\u{2028}') && !s.contains('\u{2029}'));
        assert_eq!(
            serde_json::from_str::<Value>(&s).unwrap()["a"],
            "</script><!--\u{2028}"
        );
        let s = escape_for_script("\"a&b\u{2029}\"");
        assert_eq!(serde_json::from_str::<Value>(&s).unwrap(), "a&b\u{2029}");
    }

    #[test]
    fn base64_matches_known_vectors() {
        for (input, want) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xfe], "+//+"),
        ] {
            assert_eq!(base64(input), want, "{input:?}");
        }
    }

    #[test]
    fn csp_pins_the_inline_script_by_hash() {
        use sha2::{Digest, Sha256};
        // One executable script and one data block; nothing else for a
        // hash-only script-src to block.
        assert_eq!(TEMPLATE.matches("<script").count(), 2);
        assert_eq!(TEMPLATE.matches(APP_SCRIPT_OPEN).count(), 1);
        assert_eq!(TEMPLATE.matches(SCRIPT_HASH_PLACEHOLDER).count(), 1);
        let script = app_script(TEMPLATE).unwrap();
        // Browsers hash the script text after turning CRLF into LF.
        assert!(!script.contains('\r'));
        assert!(script.len() > 1000 && !script.contains(SCRIPT_HASH_PLACEHOLDER));
        let want = base64(&Sha256::digest(script.as_bytes()));
        assert_eq!(script_hash(), want);
        assert_eq!(want.len(), 44);

        let dir = fixture("busy");
        let f = read_folder(&dir).unwrap();
        let page = render_html(&f, &build(&f, 0));
        let csp_line = page
            .lines()
            .find(|l| l.contains("Content-Security-Policy"))
            .unwrap();
        assert!(
            csp_line.contains(&format!("script-src 'sha256-{want}'")),
            "{csp_line}"
        );
        assert!(
            !csp_line.contains("script-src 'unsafe-inline'"),
            "{csp_line}"
        );
        assert!(csp_line.contains("base-uri 'none'") && csp_line.contains("form-action 'none'"));
        assert!(!page.contains(SCRIPT_HASH_PLACEHOLDER));
        // The script in the rendered page is the one that was hashed.
        assert_eq!(app_script(&page), Some(script));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn template_has_one_placeholder() {
        assert_eq!(TEMPLATE.matches(PLACEHOLDER).count(), 1);
        assert!(TEMPLATE.contains(&format!("{DATA_OPEN}{PLACEHOLDER}</script>")));
    }

    #[test]
    fn template_lists_the_new_sections() {
        for want in [
            "id: 'processes'",
            "id: 'file_events'",
            "id: 'syscalls'",
            "Guest helper",
            "Guest kernel symbols",
            "cut_by_bytes",
        ] {
            assert!(TEMPLATE.contains(want), "{want}");
        }
        for bad in [
            "innerHTML",
            "onerror",
            "onclick",
            "http://",
            "https://",
            "src=\"",
            "href=\"",
        ] {
            assert!(!TEMPLATE.contains(bad), "{bad}");
        }
    }

    #[test]
    fn template_is_a_sidebar_app() {
        for want in [
            "id: 'overview'",
            "function show(",
            "hashchange",
            "class=\"side\"",
        ] {
            assert!(TEMPLATE.contains(want), "{want}");
        }
        for gone in ["getContext('webgl'", "function renderHero", "ON_UNFOLD"] {
            assert!(!TEMPLATE.contains(gone), "{gone}");
        }
    }

    #[test]
    fn template_draws_the_overview() {
        for want in [
            "function renderOverview(",
            "function ring(",
            "function svg(",
            "createElementNS",
        ] {
            assert!(TEMPLATE.contains(want), "{want}");
        }
    }

    #[test]
    fn template_has_the_timeline() {
        for want in ["function timeline(", "from the first packet"] {
            assert!(TEMPLATE.contains(want), "{want}");
        }
    }

    #[test]
    fn sanitize_value_reaches_keys_and_nested_strings() {
        let mut v = serde_json::json!({"k\u{202E}": ["a\u{0}b", {"x": "\u{2066}"}], "n": 1});
        sanitize_value(&mut v);
        assert_eq!(
            v,
            serde_json::json!({"k\u{FFFD}": ["a\u{FFFD}b", {"x": "\u{FFFD}"}], "n": 1})
        );
    }

    #[test]
    fn busy_page_is_safe_and_self_contained() {
        let dir = fixture("busy");
        let f = read_folder(&dir).unwrap();
        let r = build(&f, 1_795_341_600);
        let page = render_html(&f, &r);

        assert_eq!(
            page.matches("</script>").count(),
            TEMPLATE.matches("</script>").count()
        );
        assert!(!page.contains("<img"));
        assert!(!page.contains(PLACEHOLDER));
        for bad in ["http://", "https://", "src=\"", "href=\""] {
            assert_eq!(page.matches(bad).count(), 0, "{bad}");
            assert!(!TEMPLATE.contains(bad), "{bad}");
        }
        assert!(TEMPLATE.contains("Content-Security-Policy"));
        for bad in ["innerHTML", "onerror", "onclick"] {
            assert!(!TEMPLATE.contains(bad), "{bad}");
        }

        let start = page.find(DATA_OPEN).unwrap() + DATA_OPEN.len();
        let end = start + page[start..].find("</script>").unwrap();
        assert!(!page[start..end].contains('<'));
        let data: Value = serde_json::from_str(&page[start..end]).unwrap();
        assert_eq!(data["report"]["summary"]["fired"], 11);
        let text = data["console"]["text"].as_str().unwrap();
        assert!(
            text.contains("</script><img src=x onerror=alert(1)>\n"),
            "{text}"
        );
        assert!(text.contains('\n') && !text.contains('\u{202E}'));
        assert_eq!(data["console"]["cut_bytes"], 0);
        for key in [
            "meta",
            "virustotal",
            "memory",
            "filesystem",
            "connections",
            "dns",
        ] {
            assert!(data[key].is_object(), "{key}");
        }
        assert!(data["commands"].is_array());
        assert!(data["files"].as_array().unwrap().len() >= 9);
        assert_eq!(
            data["housekeeping"].as_array().unwrap().len(),
            crate::report::signs::HOUSEKEEPING.len()
        );
        // Hostile strings outside the console stay inside the data block.
        let path = data["filesystem"]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|c| c["path"].as_str().filter(|p| p.starts_with("/tmp/")))
            .unwrap();
        assert_eq!(path, "/tmp/</script><!--\u{2028}\u{FFFD}\u{FFFD}x");
        let name = data["dns"]["queries"][2]["name"].as_str().unwrap();
        assert_eq!(name, "x</script><!--\u{2028}\u{FFFD}\u{FFFD}.example");
        // Rust decides; the page displays.
        let inside: Vec<Value> = data["connections"]["connections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["inside"].clone())
            .collect();
        assert_eq!(
            inside,
            [json!(true), json!(false), json!(true), json!(null)]
        );
        assert_eq!(data["memory_last"], 1);
        assert_eq!(
            data["cut"],
            json!({
                "connections": 0, "dns": 0, "filesystem": 0, "commands": 0,
                "memory_findings": 0, "processes": 0, "file_events": 0, "syscalls": 0,
            })
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_rows_are_capped_but_scoring_reads_all() {
        let dir = fixture("busy");
        let conns: Vec<Value> = (0..6000)
            .map(|i| json!({"proto": "tcp", "dst": format!("10.{}.{}.1", i / 256, i % 256), "port": 80}))
            .collect();
        fs::write(
            dir.join("connections.json"),
            json!({ "connections": conns }).to_string(),
        )
        .unwrap();
        let f = read_folder(&dir).unwrap();
        let r = build(&f, 0);
        let data = data_object(&f, &r);
        assert_eq!(
            data["connections"]["connections"].as_array().unwrap().len(),
            5000
        );
        assert_eq!(data["cut"]["connections"], 1000);
        assert_eq!(data["cut"]["dns"], 0);
        let out = r
            .signs
            .iter()
            .find(|s| s.id == "outbound_attempts")
            .unwrap();
        assert_eq!(out.detail, "6000 destination(s) with network off");

        let path = dir.join("memory.json");
        let mut mem: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let finding = mem["checkpoints"][1]["findings"][0].clone();
        mem["checkpoints"][1]["findings"] = json!(vec![finding; 600]);
        mem["checkpoints"][1]["data_pages"] = json!(vec![json!({"symbol": "x"}); 501]);
        fs::write(&path, mem.to_string()).unwrap();
        let lines: String = (0..20_005)
            .map(|i| format!("{{\"cmd\":\"/sample/{i}\"}}\n"))
            .collect();
        fs::write(dir.join("commands.jsonl"), lines).unwrap();
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        let cp = &data["memory"]["checkpoints"][1];
        assert_eq!(cp["findings"].as_array().unwrap().len(), 500);
        assert_eq!(cp["data_pages"].as_array().unwrap().len(), 500);
        assert_eq!(data["cut"]["memory_findings"], 100);
        assert_eq!(data["commands"].as_array().unwrap().len(), 20_000);
        assert_eq!(data["cut"]["commands"], 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_only_memory_has_its_index() {
        let dir = fixture("busy");
        let path = dir.join("memory.json");
        let mut v: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        v["checkpoints"].as_array_mut().unwrap().truncate(1);
        fs::write(&path, v.to_string()).unwrap();
        let f = read_folder(&dir).unwrap();
        assert_eq!(data_object(&f, &build(&f, 0))["memory_last"], 0);
        v["checkpoints"][0]["skipped"] = json!("the guest was not paused");
        fs::write(&path, v.to_string()).unwrap();
        let f = read_folder(&dir).unwrap();
        assert!(data_object(&f, &build(&f, 0))["memory_last"].is_null());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_files_are_null() {
        let dir = fixture("clean");
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        assert!(data["memory"].is_null() && data["virustotal"].is_null());
        assert!(data["memory_last"].is_null());
        assert!(data["dns"].is_object() && data["console"].is_object());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_page_is_safe_and_has_the_guest_keys() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let dir = fixture("guest");
        let f = read_folder(&dir).unwrap();
        let r = build(&f, 0);
        let page = render_html(&f, &r);
        assert_eq!(
            page.matches("</script>").count(),
            TEMPLATE.matches("</script>").count()
        );
        assert!(!page.contains("<img"));
        let start = page.find(DATA_OPEN).unwrap() + DATA_OPEN.len();
        let end = start + page[start..].find("</script>").unwrap();
        assert!(!page[start..end].contains('<'));
        let data: Value = serde_json::from_str(&page[start..end]).unwrap();

        let procs = data["processes"].as_array().unwrap();
        assert_eq!(procs.len(), 15);
        let files = data["file_events"].as_array().unwrap();
        assert_eq!(files.len(), 8);
        let calls = data["syscalls"].as_array().unwrap();
        assert_eq!(calls.len(), 12);
        assert!(data["guest"].is_object());
        assert_eq!(data["kallsyms"]["status"], "mismatch");
        assert_eq!(data["helper"]["state"], "died");
        assert!(data["helper"]["at"].is_string());

        let hostile = "</script><!--\u{2028}\u{FFFD}\u{FFFD}x";
        let word = procs.iter().find(|p| p["pid"] == 407).unwrap()["cmd"][1].clone();
        assert_eq!(word, hostile);
        assert_eq!(files[5]["path"], format!("/tmp/{hostile}"));
        assert_eq!(calls[0]["comm"], hostile);
        assert_eq!(calls[10]["sockaddr"]["path"], "/run/</script>");

        assert_eq!(
            data["cut"],
            json!({
                "connections": 0, "dns": 0, "filesystem": 0, "commands": 0,
                "memory_findings": 0, "processes": 0, "file_events": 0, "syscalls": 0,
            })
        );
        assert_eq!(
            data["cut_sample"],
            json!({"processes": 0, "file_events": 0})
        );
        assert_eq!(
            data["cut_by_bytes"],
            json!({"processes": false, "file_events": false, "syscalls": false})
        );
        assert_eq!(data["trace_budget_mib"], 16);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `n` of each embedded row of `key`, in order.
    fn ns(data: &Value, key: &str) -> Vec<u64> {
        data[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["n"].as_u64().unwrap())
            .collect()
    }

    #[test]
    fn sample_tree_rows_are_kept_first() {
        let dir = fixture("guest-clean");
        let line = |n: usize, sample: bool| {
            format!("{{\"n\":{n},\"event\":\"start\",\"pid\":{n},\"sample\":{sample}}}\n")
        };
        let lines: String = (1..=25_000)
            .map(|n| line(n, false))
            .chain((25_001..=25_100).map(|n| line(n, true)))
            .collect();
        fs::write(dir.join("processes.jsonl"), lines).unwrap();
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        let kept = ns(&data, "processes");
        assert_eq!(kept.len(), 20_000);
        assert!(kept.is_sorted());
        assert!((25_001..=25_100).all(|n| kept.contains(&n)));
        assert_eq!(kept[..19_900], (1..=19_900).collect::<Vec<u64>>()[..]);
        assert_eq!(data["cut"]["processes"], 5_100);
        assert_eq!(data["cut_sample"]["processes"], 0);

        let lines: String = (1..=20_100).map(|n| line(n, true)).collect();
        fs::write(dir.join("processes.jsonl"), lines).unwrap();
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        assert_eq!(data["processes"].as_array().unwrap().len(), 20_000);
        assert_eq!(data["cut"]["processes"], 100);
        assert_eq!(data["cut_sample"]["processes"], 100);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn odd_n_rows_sort_last_in_input_order() {
        let lines = Lines {
            rows: vec![
                json!({"n": 3, "sample": false}),
                json!({"id": "missing", "sample": false}),
                json!({"n": 1, "sample": true}),
                json!({"n": "x", "id": "text", "sample": false}),
                json!({"n": 2, "sample": false}),
            ],
            ..Lines::default()
        };
        let t = cap_trace(Some(&lines), true);
        assert_eq!(
            t.rows,
            json!([
                {"n": 1, "sample": true},
                {"n": 2, "sample": false},
                {"n": 3, "sample": false},
                {"id": "missing", "sample": false},
                {"n": "x", "id": "text", "sample": false},
            ])
        );
        assert_eq!((t.cut, t.cut_sample, t.by_bytes), (0, 0, false));
    }

    /// A row of about `kib` KiB of serialised JSON.
    fn fat_row(n: usize, sample: bool, kib: usize) -> Value {
        json!({"n": n, "sample": sample, "argv": ["a".repeat(kib * 1024)]})
    }

    #[test]
    fn byte_budget_cuts_fat_rows_before_the_row_cap() {
        // 1,000 rows of ~40 KiB: the row cap allows them all, the 16 MiB
        // budget allows about 409.
        let lines = Lines {
            rows: (1..=1_000).map(|n| fat_row(n, false, 40)).collect(),
            ..Lines::default()
        };
        let t = cap_trace(Some(&lines), false);
        let kept = t.rows.as_array().unwrap();
        assert!(kept.len() < 1_000 && kept.len() > 300, "{}", kept.len());
        let bytes: usize = kept.iter().map(|r| r.to_string().len()).sum();
        assert!(bytes <= MAX_TRACE_BYTES);
        assert!(bytes + lines.rows[kept.len()].to_string().len() > MAX_TRACE_BYTES);
        assert_eq!(kept[0]["n"], 1);
        assert_eq!(kept[kept.len() - 1]["n"], kept.len());
        assert_eq!(
            (t.cut, t.cut_sample, t.by_bytes),
            (1_000 - kept.len(), 0, true)
        );

        // Sample-first: the budget goes to sample rows first; the rest of
        // the sample rows count in cut_sample and no other row fits.
        let lines = Lines {
            rows: (1..=500)
                .map(|n| fat_row(n, false, 40))
                .chain((501..=1_000).map(|n| fat_row(n, true, 40)))
                .collect(),
            ..Lines::default()
        };
        let t = cap_trace(Some(&lines), true);
        let kept = t.rows.as_array().unwrap();
        assert!(kept.iter().all(|r| r["sample"] == true));
        assert_eq!(kept[0]["n"], 501);
        assert_eq!(t.cut, 1_000 - kept.len());
        assert_eq!(t.cut_sample, 500 - kept.len());
        assert!(t.by_bytes);
    }

    #[test]
    fn row_cap_does_not_count_as_the_byte_budget() {
        let lines = Lines {
            rows: (1..=MAX_TRACE_ROWS + 1).map(|n| json!({"n": n})).collect(),
            ..Lines::default()
        };
        let t = cap_trace(Some(&lines), false);
        assert_eq!(t.rows.as_array().unwrap().len(), MAX_TRACE_ROWS);
        assert_eq!((t.cut, t.by_bytes), (1, false));
    }

    #[test]
    fn syscalls_keep_the_first_rows() {
        let dir = fixture("guest-clean");
        let lines: String = (1..=20_005)
            .map(|n| format!("{{\"n\":{n},\"pid\":400,\"syscall\":\"openat\"}}\n"))
            .collect();
        fs::write(dir.join("syscalls.jsonl"), lines).unwrap();
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        let kept = ns(&data, "syscalls");
        assert_eq!(kept.len(), 20_000);
        assert_eq!(kept[0], 1);
        assert_eq!(data["cut"]["syscalls"], 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sample_ran_by_names_the_evidence() {
        let dir = fixture("guest");
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        assert_eq!(data["sample_ran_by"], json!(["transcript", "processes"]));
        fs::remove_file(dir.join("commands.jsonl")).unwrap();
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        assert_eq!(data["sample_ran_by"], json!(["processes"]));
        assert!(data["report"].get("sample_ran_by").is_none());
        let _ = fs::remove_dir_all(&dir);

        let dir = fixture("clean");
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        assert_eq!(data["sample_ran_by"], json!(["transcript"]));
        fs::write(dir.join("commands.jsonl"), "{\"cmd\":\"whoami\"}\n").unwrap();
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        assert_eq!(data["sample_ran_by"], json!([]));
        // A command the guest drew on an edited row does not count; one
        // the analyst typed does, and so does an old record without source.
        fs::write(
            dir.join("commands.jsonl"),
            "{\"cmd\":\"# /sample\",\"source\":\"shown\"}\n",
        )
        .unwrap();
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        assert_eq!(data["sample_ran_by"], json!([]));
        for line in [
            "{\"cmd\":\"/sample\",\"source\":\"typed\"}\n",
            "{\"cmd\":\"/sample\"}\n",
        ] {
            fs::write(dir.join("commands.jsonl"), line).unwrap();
            let f = read_folder(&dir).unwrap();
            let data = data_object(&f, &build(&f, 0));
            assert_eq!(data["sample_ran_by"], json!(["transcript"]), "{line}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_sign_detail_is_sanitised_in_json_and_on_the_page() {
        let dir = fixture("guest-clean");
        let hostile = "</script><!--\u{2028}\u{202E}\0x";
        let line = json!({"n": 1, "event": "delete", "path": format!("/sample/{hostile}"),
                          "kind": "file", "pid": 500, "sample": true});
        fs::write(dir.join("file_events.jsonl"), format!("{line}\n")).unwrap();
        let f = read_folder(&dir).unwrap();
        let r = build(&f, 0);
        let detail = |signs: &Value| {
            signs
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["id"] == "deleted_itself")
                .unwrap()["detail"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let report: Value = serde_json::from_str(&crate::report::summary::render_json(&r)).unwrap();
        // report.json gets the same U+FFFD pass as the page, so a consumer
        // that decodes it (`jq -r`) never prints a control or bidi char.
        let in_json = detail(&report["signs"]);
        assert!(
            in_json.contains(&format!("/sample/{}", sanitize(hostile))),
            "{in_json:?}"
        );
        assert!(
            !in_json.contains('\0') && !in_json.contains('\u{202E}'),
            "{in_json:?}"
        );

        let data = data_object(&f, &r);
        let page = detail(&data["report"]["signs"]);
        assert!(page.contains('\u{FFFD}'), "{page:?}");
        assert!(
            !page.contains('\0') && !page.contains('\u{202E}'),
            "{page:?}"
        );
        let html = render_html(&f, &r);
        assert_eq!(
            html.matches("</script>").count(),
            TEMPLATE.matches("</script>").count()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_guest_files_are_null() {
        let dir = fixture("clean");
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        for key in ["guest", "processes", "file_events", "syscalls", "kallsyms"] {
            assert!(data[key].is_null(), "{key}");
        }
        assert_eq!(data["helper"], json!({"state": "unknown"}));
        let _ = fs::remove_dir_all(&dir);
    }
}

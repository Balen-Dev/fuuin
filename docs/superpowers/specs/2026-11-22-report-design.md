# Scored report and HTML dashboard: design

Date: 2026-11-22. Status: approved by Balen on 2026-11-22.
Project 4 of 4 (projects 1 and 2 are on `main`: session evidence, memory
check; project 3, the guest helper, comes later and adds to this report).

## Intent

A sandbox run leaves a folder of JSON files. Balen wants one page that
reads them for the analyst: a verdict at the top, the signs that led to it
listed in plain words, and every piece of evidence below, viewable offline
by double-clicking a file. The verdict must be explainable (an analyst can
see each sign and disagree with its weight) and honest about what was not
checked. The report is the capstone's deliverable to a reader who did not
sit through the session.

## Goals

1. At the end of every sandbox run, the front writes `report.html` and
   `report.json` into the session folder, on both platforms.
2. `fuuin --report <folder>` writes the same two files for any session
   folder, old or new, and prints the path of `report.html`.
3. The page is one self-contained `.html` file: vanilla JavaScript and CSS,
   no frameworks, no CDN, no fetches. It opens from `file://` with the
   session's JSON embedded in it.
4. The verdict is a band (None / Low / Medium / High / Critical, or
   Inconclusive) plus a score from 0 to 100 that is the sum of the signs
   that fired. Every sign shows its size (strong 40, medium 20, weak 10),
   its evidence, its trust tier and an ATT&CK technique where one fits.
5. A folder with missing pieces (no `memory.json`, a `tracking_gap`, no
   VirusTotal result, a file that failed to parse) still gets a report that
   says what is missing. Nothing in the folder can make generation fail
   except an unreadable `meta.json`.
6. A VirusTotal result reaches the folder as `virustotal.json` when the
   analyst checked the same file in the same guided run (before or after
   the sandbox), so the report can show it.
7. New evidence sections (process list, syscalls, file timeline from the
   guest helper) slot in as new sign rules and new page sections without
   changing `report.json`'s shape or the page's structure.

## Non-goals

- Live VirusTotal lookups from `--report`. The command stays offline.
- A CVSS vector string or any compact code for the signs (discussed and
  dropped; the fired-signs list is the summary).
- Rendering the packet capture. The page lists the pcap files and their
  sizes and says to open them with Wireshark.
- Charts. Counts and tables are enough for this evidence.
- A `Past sessions` menu entry that opens the report. The analyst opens
  `report.html` from the folder the browser already drops them into.
- Changing what the runner writes. Projects 1 and 2 files are read as they
  are.

## Anti-goals

- A string from the guest (a file name, a DNS name, a console line, a
  kernel symbol) runs as script or breaks the page's structure. Evidence
  from malware is hostile input to the page.
- A dormant sample reads as clean. "Nothing happened" is Inconclusive
  unless the transcript shows the sample was run.
- The report sends anything anywhere, or reads anything outside the
  session folder.
- Generation failure changes a session's exit code or hides the evidence.
  The folder is the evidence; the report is a view of it.
- A page so large a browser chokes on it. Embedded text is capped and the
  page says what was cut.

## Constraints

- Rust 2024, existing crates only (serde_json, clap, owo-colors). No
  templating crate: the template is one file compiled in with
  `include_str!`, with one placeholder.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` stay
  clean. The macOS e2e tests in `tests/sandbox_e2e.rs` keep passing and
  gain assertions only (they take about six minutes and must not run
  concurrently).
- The front generates the report, not the runner: on macOS the runner's
  folder is exported to the Mac after the run, and only the front ever
  holds a VirusTotal report.
- Session folders are user-owned 0700 with 0600 files on both platforms.
  New files are written the same way, atomically (`.tmp` then rename),
  never through a symlink.
- Plain-output and `--json` behaviour of existing flags is unchanged. The
  rail gains one line per run.

## Approaches

**What goes in the folder for VirusTotal** (Balen chose 1):

1. **Write `virustotal.json` from guided mode (chosen).** When the guided
   flow checks a file and sandboxes it in the same run, in either order,
   the front writes the result into the session folder and (re)generates
   the report. Offline; plain `--sandbox` runs get no VirusTotal section.
2. Let `--report` look the hash up live with `--vt-key`. Covers every
   folder but sends the sample's hash from a command meant to be offline,
   and the report then differs run to run. Not chosen.
3. Both. Two code paths for one signal. Not chosen.

**How the score is built** (Balen chose points, with the fired-signs list
as the real summary):

1. **Points that add up, capped at 100, with bands (chosen).** Only three
   sizes so the numbers are honestly rough; the list of fired signs at the
   top of the page is what the analyst reads.
2. The worst sign decides, no numbers. Cannot say five mild things look
   worse together than one. Not chosen.
3. Points per category, each capped. A second table to explain. Not
   chosen.

**Where the thinking happens** (Balen chose 1):

1. **Rust decides, the page shows (chosen).** Rust reads the folder,
   computes signs and score, writes `report.json`, and embeds everything
   in the template. The page's JavaScript draws tables, folds sections and
   searches the console. Scoring is unit-tested with `cargo test`.
2. The page decides in JavaScript. Untestable from `cargo test`; no score
   file for scripts. Not chosen.
3. No JavaScript, static tables. No folding or search for a long console
   log or thousands of file changes. Not chosen.

## Decisions made with Balen

- `fuuin --report <FOLDER>`, folder required (`fuuin --sessions | head -n1`
  names the newest).
- Verdict bands use the CVSS severity words: None, Low, Medium, High,
  Critical. Inconclusive is the sixth state.
- Three sign sizes only: strong 40, medium 20, weak 10.
- Each sign carries a MITRE ATT&CK technique ID and name where one fits.
- No vector string.
- The top of the page is the verdict, the score (small), and the list of
  signs that fired, in plain words; signs that did not fire and checks
  that did not run are listed greyed below them.

## Design

### Files in the session folder

| File | Written by | Holds |
|---|---|---|
| `virustotal.json` | the guided front | `{"source": "virustotal", "checked": "<RFC 3339 UTC>", "sha256": "…", "found": true, "report": <the virustotal::Report as it serialises today>}`, or `"found": false, "report": null` when VirusTotal has never seen the hash. |
| `report.json` | the generator | The verdict, the score, every sign, and the coverage list (below). |
| `report.html` | the generator | The page, with `report.json` and every evidence file embedded. |

None of the three is evidence. The runner's `meta.json.files` keeps
listing only what the runner wrote; the page's own file list is read from
the folder and marks these three as `derived`.

### Reading the folder

The generator reads from the folder, each as a regular file opened without
following symlinks, never anything else:

`meta.json` (required; the only file whose absence or parse failure is an
error), `memory.json`, `filesystem.json`, `connections.json`, `dns.json`,
`virustotal.json`, `commands.jsonl`, `console.log`, and the names and
sizes of `capture.pcap*` and `tcpdump.log`.

Every optional file has three states, recorded in `report.json.coverage`:
`present`, `missing` (not in the folder) or `unreadable` (present but
failed to parse or too large; the reason is kept). A file is parsed with
`serde_json::Value` first and read field by field with defaults, so an
older or newer shape degrades to "unreadable field" notes, not a failure.

Caps (amended after the final review): a JSON file is read for scoring
up to 256 MiB; above that it is `unreadable: too large`, and a too-large
`connections.json` or `dns.json` still fires its network sign ("treated
as network activity") while disk rules stay not-checked. The page embeds
bounded rows per table (5,000 connections, 5,000 DNS queries, 20,000 disk
changes, 20,000 commands, 500 findings per checkpoint) with a cut note
naming the full file; `console.log` is embedded up to 4 MiB (the head)
with the same kind of note. When nothing fired, the sample ran, and an
evidence file was too large to read, the verdict is Inconclusive, not
None. A memory log whose last completed checkpoint is the login baseline
makes the kernel signs not-checked ("nothing was compared").

### `virustotal.json` and when it is written

The guided session keeps `last_report: Option<Report>` (today) and gains
`last_check: Option<(String, Option<Report>)>` (the hash checked and the
report, `None` when VirusTotal had never seen it) and
`last_evidence: Option<PathBuf>`, set from a sandbox outcome. After a
check that reached VirusTotal (found or unknown; not a failed lookup, not
hash-only), and after a sandbox that saved evidence, the session calls
`report::attach_virustotal(folder, &outcome)` when both are set and the
checked hash equals `meta.json`'s `sample.sha256`; the call writes
`virustotal.json` and regenerates the report. An existing
`virustotal.json` is replaced. A result for a different hash is never
written. Plain `--sandbox` and `--check` runs are unchanged.

### Signs

A sign is a rule over the evidence. `report.json.signs` lists every sign
the generator knows, fired or not, in a fixed order, so the page can show
what was checked. Each entry:

```json
{"id": "kernel_modified",
 "title": "Kernel code was changed",
 "section": "memory",
 "status": "fired" | "clear" | "noted" | "not_checked",
 "size": "strong" | "medium" | "weak" | null,
 "points": 40,
 "floor": "critical" | null,
 "detail": "some_function+0x40 (8 bytes), 1 finding at detach",
 "evidence": ["memory.json"],
 "source": "host-observed" | "virustotal" | "guest-reported",
 "attack": [{"id": "T1014", "name": "Rootkit"}],
 "note": "an earlier snapshot was lost; pages written before it were not compared"}
```

`fired` adds `points`; `noted` is shown with its detail and adds nothing;
`clear` means the check ran and found nothing; `not_checked` means the
evidence was absent or unreadable, with the reason in `note`. `floor` is
set on a sign whose firing fixes a minimum band regardless of the total.

The rules in this project, with size and technique:

| id | fires when | size | ATT&CK |
|---|---|---|---|
| `kernel_modified` | the last non-skipped checkpoint in `memory.json` has `kernel_modified: true` | strong, floor Critical | T1014 Rootkit |
| `kernel_self_patch` | findings exist and all are `self_patch` | noted | T1014 Rootkit |
| `final_check_missed` | `memory.json.final_check` starts with `missed` **and** `meta.json.end.unexpected` is true (project 2 asked that the two be read together) | medium | T1529 System Shutdown/Reboot |
| `unexpected_end` | `meta.json.end.unexpected` is true | medium | T1529 when `reason` is `guest_exited`, else none |
| `outbound_attempts` | `connections.json` has a destination that is not local to the sandbox: anything outside `172.16.0.0/12` (the session subnets, gateway and DNS stand-in, which the runner already walls off), `224.0.0.0/4` and `255.255.255.255` (multicast and broadcast), `169.254.0.0/16` (link-local), `127.0.0.0/8`, `0.0.0.0`, and for IPv6 `ff00::/8`, `fe80::/10` and `::1`; detail says how many destinations, and "with network off" when `settings.net` is `off`. The subnet itself is not in the folder, so the whole private range counts as inside. | medium | T1071 Application Layer Protocol |
| `dns_queries` | `dns.json` has any query; detail lists up to five names | weak | T1071.004 DNS |
| `persistence` | an added or modified path matches a persistence location: `/etc/cron*`, `/var/spool/cron`, `/etc/systemd`, `/lib/systemd/system`, `/usr/lib/systemd/system`, `/etc/init.d`, `/etc/rc*.d`, `/etc/ld.so.preload`, `/root/.ssh`, `/home/*/.ssh`, `/etc/profile*`, `/etc/bash.bashrc`, any `.bashrc`/`.profile`, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers*` | strong | one of T1053.003 Cron, T1543.002 Systemd Service, T1037 Boot or Logon Initialization Scripts, T1574.006 Dynamic Linker Hijacking, T1098.004 SSH Authorized Keys, T1546.004 Unix Shell Configuration Modification, T1136.001 Create Local Account, per matched path |
| `system_binaries` | an added or modified regular file under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/lib*`, `/usr/lib*`, `/boot` | medium | T1554 Compromise Host Software Binary |
| `new_executables` | an added regular file with any execute bit, outside the paths above | weak | T1105 Ingress Tool Transfer |
| `hidden_files` | an added path with a component starting with `.`, excluding the shell dotfiles already covered | weak | T1564.001 Hidden Files and Directories |
| `log_deleted` | a deleted path under `/var/log` | medium | T1070.002 Clear Linux or Mac System Logs |
| `vt_detections` | `virustotal.json` matches the sample: `malicious` ≥ 5 strong; 1 to 4 medium; `suspicious` only weak; 0 of N is `clear` with "0 of N engines"; `found: false` is `noted` with "not known to VirusTotal: a fresh or private file"; a mismatched hash or no file is `not_checked` | varies | none |

**Guest housekeeping is excluded from the disk rules.** A real clean
session (a PDF, network off, detached after `ls /sample/`) leaves exactly
`/etc/localtime` and `/etc/timezone` added, `/etc/resolv.conf` modified
and `/run/mount` added: the guest's own boot. The disk rules skip these
paths, plus `/etc/hostname`, `/etc/machine-id`, anything under `/run`,
`/var/log` modifications (`log_deleted` counts deletions only), and the
shell history files `.ash_history`, `.bash_history`, `.sh_history` and
`.lesshst` (the analyst's own commands create them; they are not hidden
files). The list is one constant, named in the page's Disk section as
"ignored as guest housekeeping", so an analyst can see what was skipped.
Nothing else is excluded: a persistence hit under `/etc` is still a hit.

`unexpected_end` and `final_check_missed` both fire on a guest that died
with the memory check on. That is intended: two mediums make the strong
signal project 2 asked for when the two are read together (High), while
the same end with the check off is Medium.

`filesystem.json` paths are already sanitised by the runner and the
guest's `/proc`, `/sys`, `/dev` and `/tmp` never appear in it.
Every sign in this project is `host-observed` except `vt_detections`
(`virustotal`). The guest helper's signs will be `guest-reported`; the
page shows the tier on each row so the analyst can weigh it.

### Verdict

- `score` = the sum of `points` over fired signs, capped at 100.
- `band`: None at 0, Low 10 to 19, Medium 20 to 39, High 40 to 69,
  Critical 70 and above; then raised to any fired sign's `floor`.
- `inconclusive` is true when no sign fired and the transcript does not
  show the sample being run: `commands.jsonl` is missing, or no command in
  it mentions `/sample` or the sample's file name (`meta.json`'s
  `sample.name`, which is also its name under `/sample/`; this covers
  `cd /sample` followed by `./name`). Listing the folder counts as
  "run" under this rule; the page says the rule is a transcript
  heuristic. The band is then `Inconclusive` and the page
  says "no command ran the sample; a dormant sample is not a clean one".
  Once any sign fires, the verdict stands whether or not the sample was
  seen to run (an unexpected end is evidence on its own).
- `summary`: one sentence for the rail and the top of the page, built from
  the band and the count of fired signs, for example "High: 3 signs fired,
  2 checks did not run".

`report.json`:

```json
{"fuuin_version": "0.1.0", "generated": "2026-11-22T10:00:00Z",
 "session": "fuuin_x_2026-11-22_09-40-00",
 "verdict": {"band": "high", "score": 60, "inconclusive": false,
             "summary": "High: 3 signs fired, 2 checks did not run"},
 "sample_ran": true,
 "signs": [ … ],
 "coverage": [{"file": "memory.json", "status": "missing",
               "note": "memory check was off"}, …]}
```

Field names are snake_case and times RFC 3339 UTC, as in projects 1 and 2.
Adding a sign or a coverage entry never changes this shape.

### The page

One template, `src/report/template.html`, with inline `<style>` and
`<script>` and a single placeholder inside
`<script id="fuuin-data" type="application/json">…</script>`. The
generator replaces the placeholder with one JSON object:

```json
{"report": <report.json>, "meta": <meta.json>, "virustotal": …,
 "memory": …, "filesystem": …, "connections": …, "dns": …,
 "commands": [<each parsed line>], "console": {"text": "…", "cut_bytes": 0},
 "files": [{"name": "capture.pcap0", "bytes": 123, "source": "host-observed", "format": "pcap"}, …]}
```

Absent files are `null`. The page reads the block with `JSON.parse` on
its `textContent` and renders every section from it.

Layout, top to bottom, each section foldable with its count in the header:

1. **Verdict.** Band word coloured by band, score small beside it, the
   summary line, then the sign list: fired signs first (title, detail,
   size, tier, ATT&CK ID linking nowhere, just text), then noted, then
   clear and not-checked greyed. Inconclusive shows its sentence in place
   of the score.
2. **Session.** Sample name, SHA-256, size, start and end, how it ended
   (red when unexpected), settings (net, user, hostname, lived-in, CPUs,
   RAM, disk, memory check), `meta.json` notes.
3. **VirusTotal.** Engines flagged out of total, type, known names, first
   and last seen, the detections table; or "not checked in this run".
4. **Memory check.** Mode, symbol map, final check, tracking gap; a table
   of checkpoints (time, trigger, pause, pages by region, kernel modified);
   the findings of the last checkpoint (region, class, symbol+offset,
   address, length, before and after hex); or why it did not run.
5. **Network.** Connections table (proto, destination, port, first, last,
   packets, bytes, replied) and DNS table (time, name, type, status,
   answers); a line saying network was off when it was.
6. **Disk.** Summary counts, the accuracy note, a filter by change kind
   and a text filter, the changes table (change, path, kind, size, mode,
   owner, mtime, sha256, what changed).
7. **Commands.** The transcript's commands and events in order with times.
8. **Console.** The log with ANSI escapes stripped (by the generator, in
   Rust), in a `<pre>`, with a search box that highlights matches and a
   note when the embedded text was cut.
9. **Files.** Every file in the folder with size, format and source, the
   pcap files with "open with Wireshark".

No fonts or images are loaded. Monospace for hashes, paths, hex and the
console. Works at phone width.

**Visual direction (settled with Balen on mockups, 2026-11-22).** The
reference is `docs/superpowers/specs/2026-11-22-report-mockup.html`; the
real page follows it.

- **Dark only.** No light mode and no toggle. Background near-black with
  a blue-grey tint (`#0a0b0f`) and a faint warm radial glow at the top;
  surfaces are glass (`rgba(255,255,255,.04)` with a 1px
  `rgba(255,255,255,.08)` edge); text `#eef0f4`, muted `#8b909c`.
- **Band colours:** Critical and High coral-to-orange (`#ff5a5f` →
  `#ff8a65`), Medium amber, Low blue, None green, Inconclusive grey. The
  verdict word is a gradient of its band colour; chips and the sphere use
  the band colour.
- **Clean, Apple-like type and spacing:** the system font stack, a
  centred hero with the verdict word at about 100px, a sticky frosted
  nav bar with the section names, generous air, thin rules.
- **The sphere:** a hand-written WebGL point sphere (about 1,600 points,
  slow rotation, depth-faded, tinted by the band) behind the hero. No
  library; hidden under `prefers-reduced-motion` or without WebGL.
- **Motion, kept calm:** the hero rises out of a soft blur; the score
  counts up over about a second; sections fade and rise as they scroll
  into view; sign rows arrive staggered. Every sign is a glass card that
  lifts toward the viewer (`translateZ`) on hover. The "at a glance"
  panel tilts a few degrees with the mouse, with a glow that follows the
  cursor and its numbers floating in front of the glass. The memory page
  map (a canvas: kernel rows on top, written pages blue, modified code
  red, untouched dim) lies flat and tilts only on hover. Nothing else
  moves; no bars, ribbons or orbit diagrams (tried and dropped as too
  much).
- Everything respects `prefers-reduced-motion`: static page, no canvas.

**Quality bar.** The page should look and feel like a product, not a
generated table dump: the verdict is the one thing you see first, the
band colour carries through the page, tables stay readable with hundreds
of rows (sticky headers, zebra rows, right-aligned numbers, truncated
hashes that expand on click), folds and filters are keyboard-usable, and
there are no layout jumps on load. Empty and missing states are designed,
not blank. The builder uses the frontend-design skill when writing the
template and reviews the result in a browser at desktop and phone widths
before calling it done.

Adding a section later is: a new key in the data object, a new renderer
function in the script, a new entry in the page's section list, and new
sign rules in Rust.

### Escaping and hostile strings

- The data object is serialised with `serde_json`, then every `<`, `>`
  and `&` in the whole string is replaced by `<`, `>`, `&`,
  and U+2028 and U+2029 by ` ` and ` `. The block can then
  never contain `</script`, `<!--` or a raw line separator, whatever the
  guest wrote. These escapes are valid JSON, so `JSON.parse` gives the
  original strings back.
- The script builds the DOM with `createElement` and `textContent` only.
  No `innerHTML`, no `insertAdjacentHTML`, no attribute set from data
  except `class` from a fixed set. The template has no inline event
  handlers and no `href` or `src` from data.
- The generator additionally replaces control characters and bidi
  override characters in every string it embeds with U+FFFD (the existing
  `ui::report::sanitize`), after stripping ANSI escapes from the console.
- A `<meta http-equiv="Content-Security-Policy">` with `default-src
  'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'` makes any
  fetch, image or frame fail even if a bug slipped one in.

### Where generation is wired in

- `src/report/` (new module): `read_folder`, `score`, `render_json`,
  `render_html`, `generate(folder) -> io::Result<PathBuf>`,
  `attach_virustotal(folder, &Report) -> io::Result<PathBuf>`.
- `front::run_macos` and `front::run_linux`: after the evidence folder is
  known and before `finish`, call `generate`; on `Ok` the rail's closing
  step gains the note `Report: <folder>/report.html` and the summary
  sentence; on `Err` a note says the report could not be written and why.
  The exit code is never affected. The unexpected-end alert gets the same
  two lines after its hint.
- `cli`: `--report <FOLDER>` joins the mode group. `Mode::Report(PathBuf)`
  is handled before the guided gate like `--sessions`: plain output, the
  path of `report.html` on stdout, exit 0; on error one line on stderr
  and exit 1. The folder may be any directory holding a `meta.json`; it
  need not be under the sessions folder.
- `guided`: as in "`virustotal.json` and when it is written".

### Tests

- Scoring: fixture folders built in a temp dir from small JSON strings,
  one per case: full folder with everything firing; no `memory.json`;
  `memory.json` with `skipped`; a `tracking_gap`; a `final_check` missed
  with and without an unexpected end; no `virustotal.json`; a
  `virustotal.json` for another hash; a clean run with the sample run
  (None); a clean run where the sample was never run (Inconclusive); a
  floor raising Medium to Critical; the 100 cap; an unreadable file
  recorded in coverage; a missing `meta.json` is the only error.
- Rules: each disk rule on a path list; the outbound rule with gateway,
  subnet, multicast and public addresses, net on and off.
- HTML: a folder whose strings hold `</script>`, `<!--`, `<img
  onerror=…>`, U+2028, a bidi override and a NUL: the page contains the
  closing `</script>` exactly where the template has it, no `<img`, and
  the embedded block parses back to the escaped strings; the template has
  no `http://`, `https://`, `src=` or `href=` other than the CSP meta; the
  file is written 0600 and a symlink at `report.html` is refused.
- CLI (`tests/cli_plain.rs`): `--report` on a scratch folder with a
  minimal `meta.json` prints the path and writes both files; on a missing
  folder exits 1 with one line on stderr; `--report` conflicts with the
  other modes.
- Guided: the state machine writes `virustotal.json` for check-then-
  sandbox and sandbox-then-check with a fake `Actions`, and not for a
  different file.
- e2e (`tests/sandbox_e2e.rs`): `the_session` also asserts `report.html`
  and `report.json` exist, `report.json.verdict.band` is a known word, and
  `report.html` contains the session name; the memory-check runs assert
  the `kernel_modified` sign is `clear`. No new runs.

### README

A "Report" section after "Session evidence": what the two files are, how
to open the page, the bands and the three sizes, that the list of signs is
the summary and the score is a rough sum, the Inconclusive rule, the
`--report` flag, and that `virustotal.json` appears only after a guided
check of the same file. The evidence table gains the three derived files.

## Settled after the builder review (Claude's calls)

- **"Inside" for the outbound rule is the whole `172.16.0.0/12` range**
  plus multicast, broadcast, link-local and loopback, because the
  session's `/30` is not recorded in the folder and the runner already
  drops that range. A guest talking to its gateway or DNS stand-in with
  network off never fires the sign.
- **A guest-housekeeping exclusion list** for the disk rules, taken from a
  real clean session, shown on the page.
- **A hash VirusTotal has never seen is recorded** (`found: false`) and
  shown as a note, not as "not checked", so the page can tell the two
  apart.
- **Two mediums on an unexpected end with the memory check on** is the
  intended reading of project 2's "treat the two together as a strong
  signal".
- **The sample-ran heuristic** matches `/sample` or the sample's file name
  in any command.

## Left to the builder

- The exact CSS and the fold/search behaviour, within the layout above.
- How the sign table is expressed in Rust (a list of rule functions over a
  parsed `Folder` struct is the suggestion) so that adding a rule is one
  entry.
- The ANSI-stripping rule for the console (the transcript filter in
  `transcript.rs` already parses CSI sequences; reuse or mirror it).
- Whether `report.json` is pretty-printed (yes, like the other JSON files).
- The wording of each sign's `detail` and `note`, in the plain style of
  the rail lines.

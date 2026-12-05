# Report Page Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `report.html` from one long scrolling page into a sidebar layout with an Overview page of charts and one section shown at a time.

**Architecture:** Only `src/report/template.html` changes. The existing render functions (`renderSession`, `renderMemory`, and the rest) stay and draw into page containers. A small router shows one page at a time from the URL hash. The Overview page is new and draws SVG charts from the data block Rust already embeds.

**Tech Stack:** Plain HTML, CSS and ES5 JavaScript in one file. Rust string tests in `src/report/html.rs`.

**Spec:** `docs/superpowers/specs/2026-12-05-report-page-redesign-design.md`

## Global Constraints

- The template must not contain `innerHTML`, `onerror`, `onclick`, `http://`, `https://`, `src="`, `href="`. The SVG namespace is assembled: `'http' + ':' + '//www.w3.org/2000/svg'`.
- Text enters the DOM with `textContent` only. Classes come from fixed strings.
- The CSP stays as it is. No external resources.
- `/*__FUUIN_DATA__*/` appears exactly once, inside `<script id="fuuin-data" type="application/json">`.
- No score, band or severity anywhere. Fired counts only.
- Dark theme only. Keep the existing colour tokens.
- Every widget has an empty state for missing or cut evidence.
- Sign `section` values: `memory`, `session`, `guest`, `network`, `disk`, `virustotal`, `processes`, `file_events`, `syscalls`. `guest` belongs to the Session page.

## Review Focus

1. A run with no guest helper (no `processes.jsonl`, `file_events.jsonl`, `syscalls.jsonl`): Overview must still draw, with empty lanes and dashes on cards.
2. An inconclusive run (`summary.inconclusive`): the ring centre says "Inconclusive", not "0".
3. An unknown or stale hash such as `#nothing`: falls back to Overview.
4. Narrow screens (375 px): the sidebar becomes a top menu, nothing scrolls sideways.
5. The memory map canvas is drawn while its page is hidden: it must be drawn when its page is shown (today's `ON_UNFOLD` hook).

---

### Task 1: Page shell, sidebar and router

**Files:**
- Modify: `src/report/template.html` (CSS for `.bar`, hero, `.sec`, `.fold`; `build()`; delete `sphere()`, `renderHero()`, the tilt panel and reveal-on-scroll)
- Test: `src/report/html.rs` (tests module)

**Interfaces:**
- Produces: `PAGES` (array of `{ id, title, group, render }`, `group` is `'main'` or `'more'`), `show(id)`, `ON_SHOW` (map id → function, replaces `ON_UNFOLD`), `firedIn(pageId)` → number of fired signs whose section maps to that page, `signsFor(pageId)` → signs for that page, `signList(signs)` → compact sign rows.

- [ ] **Step 1: Write the failing test** `template_is_a_sidebar_app` asserting the template contains `id: 'overview'`, `function show(`, `hashchange`, `class="side"`, and does not contain `getContext('webgl'` or `function renderHero`.
- [ ] **Step 2: Run** `cargo test --lib report::html::tests::template_is_a_sidebar_app`. Expected: FAIL.
- [ ] **Step 3: Implement.** Top bar (brand, sample name, duration, network, end, version). Sidebar with Overview, the main pages with fired badges (`Signs, Processes, Disk, Network, File timeline, Syscalls, Memory, VirusTotal`), then the `more` group (`Session, Commands, Console, Files`). Each page is a `<section>` with a heading and its body; only one is visible. `show(id)` sets the hash, toggles `hidden`, scrolls to top, calls `ON_SHOW[id]`. Unknown hash → `overview`. Each section page except Signs starts with `signList(signsFor(id))` when non-empty. The render-error fallback stays. Below 760 px the sidebar becomes a horizontal scrolling menu under the top bar. Keep the footer.
- [ ] **Step 4: Run** `cargo test --lib report::html`. Expected: PASS, including the existing template tests.

### Task 2: Overview page

**Files:**
- Modify: `src/report/template.html` (new `renderOverview`, `svg(tag, attrs)`, `ring(counts)`, card builder reusing today's glance-panel logic)
- Test: `src/report/html.rs`

**Interfaces:**
- Consumes: `PAGES`, `show(id)`, `signList` from Task 1.
- Produces: `svg(tag, attrs)` → SVG element, used by Task 3.

- [ ] **Step 1: Write the failing test** `template_draws_the_overview` asserting `function renderOverview(`, `function ring(`, `function svg(` and `createElementNS` are present.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement.** Ring with fired, noted, clear, not checked arcs; centre shows the fired count or "Inconclusive". Four cards (Processes, Disk, Network, Memory) carrying today's glance-panel numbers and empty states; each card calls `show()` for its page. "What fired" rows: title, detail, section tag, ATT&CK ids; click opens the page. One folded line for the rest that expands in place. One quiet line: a fired sign says what was seen, not that the sample is malicious. Ran line (today's `ranLine()`) under the header.
- [ ] **Step 4: Run** `cargo test --lib report::html`. Expected: PASS.

### Task 3: Activity timeline and network times

**Files:**
- Modify: `src/report/template.html` (new `timeline()`, used by `renderOverview`; Network tables)
- Test: `src/report/html.rs`

**Interfaces:**
- Consumes: `svg()` from Task 2.

- [ ] **Step 1: Write the failing test** `template_has_the_timeline` asserting `function timeline(` and `from the first packet` are present.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement.** Lanes: Processes (`D.processes` start lines, field `t`), Files (`D.file_events`, `t`), Network (`D.connections.connections[].first` and `D.dns.queries[].t`, seconds from the first captured packet), Syscalls (`D.syscalls`, `t`). Axis from `META.started` to `META.ended` (or the last event). Network seconds are placed from `META.started` and the lane label says "approx." because the first packet time is not recorded. Bucket marks into columns so thousands of rows stay cheap; sample-tree marks (`sample === true`) drawn in the accent, others dim. Shade the span from the first to the last sample-tree mark. A native `<title>` per column gives the hover text (counts per lane). Empty lane says why (coverage note). In the Network tables, show `first`, `last` and DNS `t` as `+74.21 s` with a header note "seconds from the first packet", replacing the wrong clock times.
- [ ] **Step 4: Run** `cargo test --lib report::html`. Expected: PASS.

### Task 4: Verify on real pages

- [ ] **Step 1:** `cargo build --release`, copy the demo session folder to the scratchpad, run `target/release/fuuin --report <copy>`, and do the same for `src/report/fixtures/busy` and `src/report/fixtures/guest` copies.
- [ ] **Step 2:** Serve with `python3 -m http.server --bind 127.0.0.1` and open each page in the browser pane: Overview at desktop and 375 px, every sidebar page, `#nothing`, the memory map, the console search, the process tree. Check the console for errors.
- [ ] **Step 3:** `cargo test` (whole suite) and `cargo clippy --all-targets -- -D warnings`. Expected: all pass.
- [ ] **Step 4:** No commit. Show Balen the page and ask before any git step.

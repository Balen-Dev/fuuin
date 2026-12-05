# Report page redesign

## Why

`report.html` is one long page: a large heading, then 12 stacked sections, and
the Signs section lists all 28 signs with the 18 clear ones mixed in. After a
run the analyst cannot see at a glance what happened, and the detail is
overwhelming. The main reader is the analyst (Balen) reviewing runs, so the
page should be dense and quick to scan, not showy.

## Goals

- An Overview page that answers "what did the sample do" in a few seconds,
  with charts.
- Details live in sections you open one at a time.
- Fired signs stand out. Clear, noted and not checked signs are available but
  folded away.

## Non-goals

- No change to the data Rust embeds in the page, to `report.json`, or to the
  sign rules. Only `src/report/template.html` changes (plus tests that name
  template strings, if any must move).
- No score, band or severity of any kind. The page counts fired signs only.
- No light theme. The page stays dark.

## Anti-goals

- A page that looks nicer but hides evidence: every table, filter and note
  the current page shows must still be reachable.
- Anything that breaks the page's safety rules (below).

## Constraints (unchanged from today)

- One self-contained file. The CSP allows inline style and script only, so no
  libraries, fonts or images. Charts are hand-drawn SVG built with
  `createElementNS`.
- The template may not contain `innerHTML`, `onerror`, `onclick`, `http://`,
  `https://`, `src="` or `href="` (tests in `src/report/html.rs`). The SVG
  namespace string must therefore be assembled, not written literally.
- Text goes in with `textContent` only.
- Every input may be missing or cut; each widget needs an empty state, as
  today.
- `prefers-reduced-motion` and narrow screens keep working.

## Approaches considered

- **A. Overview on top, tabs below.** Simple, but the tabs scroll away in long
  tables.
- **B. Sidebar plus an Overview page.** Chosen by Balen from the mockups. The
  sidebar stays in view and shows fired counts per section.
- **C. Keep the long page, add an overview, fold everything.** Least work,
  still one long scroll, which is the complaint.

## Design (B)

**Top bar.** Brand, sample name, duration, network on/off, how it ended,
fuuin version. Replaces the animated hero (the WebGL background goes).

**Sidebar.** Overview first. Then the evidence sections, each with a badge
holding the number of fired signs whose `section` maps to it (blank or dim
when zero, a dash when that evidence is missing): Signs, Processes, Disk,
Network, File timeline, Syscalls, Memory, VirusTotal. Then a quieter group:
Session, Commands, Console, Files. Clicking shows that page on the right. The
current page is kept in the URL hash (`#network`) so reload and back work.
Below about 760 px wide the sidebar becomes a horizontal menu at the top.

**Overview page.**
1. Signs ring: fired, noted, clear, not checked, with the fired count in the
   middle and an "Inconclusive" state when `summary.inconclusive` is true.
2. Activity timeline: one lane each for processes, file events, network and
   syscalls on a shared time axis from session start to end, with the
   sample's active window shaded. Sample-tree events are drawn stronger than
   the rest. Hovering a mark shows what it was.
3. Four cards: Processes (sample-tree size and depth), Disk (changes and how
   many fired), Network (destinations and DNS queries), Memory (kernel
   unchanged or findings). Each opens its section. Missing evidence shows the
   coverage note, as the glance panel does today.
4. What fired: one row per fired sign with title, detail, section tag and
   ATT&CK ids, clicking opens its section. Below it a single folded line,
   "18 clear, 1 noted, 1 not checked", that expands in place.
5. The existing reminder that a fired sign says what was seen, not that the
   sample is malicious, stays as one quiet line.

**Section pages.** Each keeps today's content (tables, filters, search,
process tree, memory map, console search). New: the section's own signs sit
at its top as a compact list, fired first, so the page explains why it
matters before the raw data. The Signs page is the full list, grouped as
today.

## Calls I made (Balen can overrule)

- The animated hero and 3D tilt effects go. They cost space and do not help
  analysis. Short fades stay.
- Section mapping for badges: `file_events` and `syscalls` keep their own
  pages; `session` and `guest` signs show on Session.
- Network times in `connections.json` and `dns.json` are seconds from the
  capture start, not wall clock. The timeline places them relative to session
  start; the builder confirms this against the pcap start before relying on
  it.

## Left to the builder

Exact spacing, colours within the existing palette, tooltip styling, how many
fired rows show before "show all", and the timeline's bucket size.

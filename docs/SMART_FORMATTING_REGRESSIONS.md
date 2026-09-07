# Smart formatting regression review — 2026-09-08

The user reported regressions in SIEM pages, including Sentinel, Splunk and
Defender. No exact failing selection or authenticated session was supplied.
The review therefore combines archived HTML fixtures with representative DOM
layouts and real Chromium rendering. It cannot establish compatibility with
every version or configuration of those products.

## Corrections

| Input | Correction and regression coverage |
| --- | --- |
| Whole native tables and ARIA grids | Resolve range endpoints on containers to selected cells; retain table structure. |
| One selected two-column row | Preserve the previous `host-23: High` output, explicitly requested by the user. |
| Highlighted JSON and code | Preserve adjacent spans, whitespace-only nodes, indentation and line breaks; exclude hidden text and internal attribute payloads. |
| Highlighted field values | Avoid injecting spaces into process names, IP addresses or punctuation. |
| TSV | Preserve empty leading/trailing cells and colons inside tab-separated values. |
| Mixed text and logfmt | Require every nonblank line to participate before using logfmt extraction. |
| Commands with continuation lines | Keep unmatched lines through the frozen-text fallback. |
| Open Shadow DOM | Share resolved composed ranges between semantic extraction and visual capture. |
| Inputs and textareas | Read only the active selected substring; ignore passwords and prevent stale page selection reuse when the input selection is empty. |
| Live DOM mutation | Use the same frozen snapshot fallback with or without a caller-supplied snapshot. |

Existing JSON recovery, CEF, quoted logfmt, explicit labels, hidden/action node
filtering and partial-selection tests remain in the suite. The changes do not
alter IOC-check reports, exports or quick facts.

## Verification

- Automated regression cases are in `smartFormattingRegression.test.ts`, plus
  five rendered-geometry comparisons using existing Sentinel, Splunk and OSINT
  fixtures in `smartFormattingFixtures.test.ts`.
- A local browser harness passed 17 checks using the actual formatter bundle:
  Sentinel-style grids, Splunk marked fields, Defender-style property tables,
  highlighted JSON with line breaks, command continuations, TSV edge cells,
  unmarked CSS grids and open Shadow DOM tables at container widths of 320 and
  720 pixels, plus a selected textarea substring.
- `pnpm verify` passed: 464 tests passed, one optional external-catalogue test
  skipped, TypeScript passed, Chrome/Edge/Firefox builds and generated manifest,
  file and runtime-bundle validation passed. `git diff --check` also passed.

## Limits and follow-up

The browser harness validates DOM extraction in Chromium, not authenticated
live product sessions or installed-extension interaction in all three browsers.
Before a future release, repeat representative selections in live SIEM sessions
and use any failure as an anonymized regression fixture.

Virtualized rows absent from the DOM, canvas-rendered text, inaccessible closed
shadow roots and frames where the content script cannot run are not recoverable
through ordinary DOM selection. Internal `data-raw`/`data-json` payloads are not
used to manufacture missing selected content. Ambiguous text is preserved where
the conservative parser cannot establish a complete structure.

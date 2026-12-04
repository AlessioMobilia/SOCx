# Code review — 2026-12-04

Source inspection covered content scripts, selection and clipboard paths, Bulk
Check and subnet lookups, provider requests and caches, query pack imports,
settings backups, exports, extension messaging and generated manifests.

## IP and subnet intelligence

- The workspace, Bulk Check and floating result share the same AbuseIPDB block
  check and plan limits. The background keeps cumulative reported-IP counts by
  confidence threshold. The workspace recalculates its verdict and flagged
  filter from those counts without querying the provider again.
- A successful block check can make one extra, non-verbose AbuseIPDB request
  for the first usable address. The sample identifies the address behind the
  ISP, usage, country, domain and hostname fields. Attribution is available
  for clean blocks too, and an unavailable sample leaves the block verdict
  intact. [AbuseIPDB API v2](https://docs.abuseipdb.com/#check-block-endpoint)
- Clipboard and exports carry the block summary and count. The sampled
  attribution is displayed in the interface. Standalone IPs keep a separate
  verdict and intelligence report.
- Changing the input or prefix during a check releases the workspace loading
  state and discards late results. On startup, the workspace loads preferences
  and input before persisting React state.

## Security and logic

- Encoded untrusted provider text before rendering the floating tooltip and
  neutralized formula prefixes in generated CSV strings. Removed console
  logging of selected content, copied messages and selected IOCs.
  [OWASP CSV Injection](https://community.owasp.org/attacks/CSV_Injection)
- Scoped query-catalogue tokens to the configured source origin. Cross-origin
  includes and their files are fetched without the source token, and requests
  with tokens require a direct response. Provider requests also reject
  redirects and omit cookies.
- Added a 15-second network timeout for provider and catalogue requests.
  The API coordinator surfaces rate-limit errors if the server's retry delay
  exceeds the inline wait window.
  [Chrome service-worker lifecycle](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle)
- Bulk enrichment skips non-public standalone IPs using the same scope
  classifier as the subnet workspace. Input arrays ignore non-string items and
  CIDR normalization rejects trailing slash segments.
- Updated compatible development dependencies, including the Windows
  `cross-spawn` dependency with the critical advisory.
  [cross-spawn advisory](https://github.com/advisories/GHSA-ghv9-86vm-4v8m)

## Verification

- `pnpm verify` passed with 492 tests, TypeScript, all three production builds,
  and manifest, referenced-file and runtime-bundle validation.
- The producer validator and the extension's catalogue test passed with the
  local `socx-query-packs` checkout at `67cc55e` with 22 dialects, 14 packs and
  139 templates.
- Loaded both MV3 builds in isolated Chromium profiles. With two simulated
  AbuseIPDB responses, checked popup rendering, background messaging, the
  subnet count, ISP attribution, and a confidence change without another
  request. Live authenticated provider calls and interactive Firefox checks
  remain unverified.
- Firefox's `web-ext lint` reported zero errors and 22 static warnings on
  `innerHTML` assignments. The generated sites flagged by the tool map to
  React and Tippy internals and the provider copy button's static SVG. A
  targeted scan of tracked source files found no matches for the private-key
  and common token patterns checked.

## Residual issues and follow-ups

- `pnpm audit --prod` reported zero advisories. The full audit fell from 40
  to 4, all moderate and development-only. They affect
  `@parcel/reporter-dev-server`, `glob` and `minimatch`. Resolve them through
  their parent toolchain upgrades and reverify all targets. The existing
  `htmlnano`/`svgo` peer mismatch also remains.
  [Parcel advisory](https://github.com/advisories/GHSA-qm9p-f9j5-w83w)
  [Glob advisory](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)
  [Minimatch glob advisory](https://github.com/advisories/GHSA-g3hv-75wg-m249)
  [Minimatch literal matching advisory](https://github.com/advisories/GHSA-c859-jr93-m5j4)
- Introduce incremental results and request cancellation for larger subnet
  batches. Editing the input currently invalidates the response in the UI,
  while the background request may continue to use provider quota.
- Evaluate optional host permissions for user-configured query sources and
  intentional activation of page-wide selection tools. This changes browser
  permission prompts and needs an explicit compatibility review.
- Scope provider cache entries to the active credential configuration so key
  changes take effect immediately. The current short-lived response cache is
  keyed by provider, target and lookup mode.

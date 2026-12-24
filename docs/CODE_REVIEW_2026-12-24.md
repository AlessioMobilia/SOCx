# Code review — 2026-12-24

Logic and security review of the extension, together with a revision of the
public catalogue [socx-query-packs](https://github.com/AlessioMobilia/socx-query-packs).

## Queries

- **Indicators could leave the string that contains them.** A URL with a quote
  could close a regular expression literal in a shell, PowerShell or UDM query
  and continue as query text. Quotes and line breaks now become `.` in regex
  values, and line breaks are escaped in quoted ones.
- **Merging several indicator types changed the meaning of the query.** The
  joined comparisons had no parentheses, so `and` conditions applied to the
  first or last type only. They are now enclosed.
- **Merging broke lists inside a string.** `{{field}} ~= "{{iocs|regex}}"` lost
  its closing quote in every copy but the last. The Cortex command line query of
  the public catalogue was affected. Such templates now produce one query per
  type.
- `excludePrivate` only applies to IP values, and covers CGNAT, link-local and
  ULA ranges. Hyphens are no longer escaped in regular expressions.
- The Kibana dialect escapes values like a quoted KQL string, not like Lucene.
- The `quote` filter produces valid PowerShell literals.
- Readable collections skip queries that need indicators, with a warning.

## Indicators, providers and page integration

- Corrected recognition of ASN, IPv6 and private addresses, the VirusTotal URL
  identifier, and the AlienVault and Robtex links. Private addresses are not
  sent to the reputation providers.
- The context menu works on selections that contain no indicator.
- Page scripts can no longer trigger the floating controls with synthetic
  clicks. Password fields are excluded from selection handling.

## Storage and network

- Concurrent changes to the query sources are serialized, so one no longer
  overwrites the other.
- Downloads of query sources are limited to 4 MB per file and cached provider
  responses to 4 million characters. A redirect from HTTPS to HTTP is refused.

## Verification

- 543 tests and the TypeScript check passed. The Chrome, Edge and Firefox builds
  completed, and `scripts/validate-builds.mjs` accepted all three.
- The extension validated and rendered the revised catalogue without warnings:
  22 dialects, 14 packs, 186 queries.
- The validators and renderers of 1.5.5, 1.6.0, 1.7.1 and 1.8.0 accept the same
  packs. No published pack or query id was removed.
- The four hunting documents were parsed by the Markdown importer, 88 queries,
  without warnings.

## Not verified

- No query was run on a live tenant. Microsoft, Splunk, CrowdStrike, Google and
  Elastic syntax and field names were compared with the vendor documentation
  where it is public. QRadar AQL, Palo Alto XQL, Trend Vision One and FortiSIEM
  could not be checked there; the packs of the last two, the multi-platform one
  and "Other platforms" are marked as unverified.
- The extension was not exercised by hand in Chrome, Edge or Firefox, and no
  authenticated provider request was made.
- `pnpm audit --prod` reported no known vulnerabilities. Development
  dependencies were not audited again.

## Open choices

These change what the user sees, so they need a decision first.

- Any AbuseIPDB score above 0 is shown as malicious. A threshold would reduce
  false alarms.
- UrlScan supports domains and Robtex supports IP addresses, but the menus do
  not offer them.
- The `query-sources` message handler does not check its sender. It is not
  reachable from web pages; a check would add defence in depth.

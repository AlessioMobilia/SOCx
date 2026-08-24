# SOCx 1.7.0

This release adds a unified IP and subnet intelligence workflow, expands
provider enrichment, and improves reporting, exports and settings management.

## IP and subnet intelligence

- One workspace now extracts IPs and CIDR blocks, calculates complete IPv4 and
  IPv6 network details, and checks supported public targets with AbuseIPDB.
- Subnet results include class, masks, broadcast, complete and usable ranges,
  address counts, host identifiers and advanced representations.
- Bulk Check and floating IOC actions recognize subnets and share the same
  provider-aware reporting logic.
- Free AbuseIPDB block limits are handled without invalid requests, while paid
  plans may submit larger ranges for API-side validation.

## Enrichment and reports

- Optional IP-API/ipapi.is and IPinfo enrichment adds geolocation, ASN,
  organization and available privacy signals.
- AbuseIPDB, IP-API, IPinfo and ProxyCheck results are merged into one compact
  report instead of provider-specific panels.
- Negative risk flags are hidden; ProxyCheck operator and risk-score fields use
  consistent severity colors.
- Floating subnet results always show and copy local network details even when
  AbuseIPDB cannot run, with provider errors displayed separately in the UI.

## Copy and export

- Copy controls support complete reports, grouped subnet targets and flagged
  results without repeating redundant input data.
- IP & Subnet Intelligence exports complete results to TXT, CSV and Excel.
- Result cards use a full-width, one-per-row layout with accessible tooltips.

## Settings and query packs

- Settings can be exported and restored, including API credentials, provider
  preferences, custom services and query-pack configuration.
- Query sources can accept updated packs automatically per source, enabled by
  default, while still supporting manual review when desired.
- The AbuseIPDB Free/Paid selector is located beside its API key in Options and
  applies consistently to all subnet-check entry points.

## Validation

The complete test suite, TypeScript validation, Chrome and Edge Manifest V3
builds, Firefox Manifest V2 build, and manifest/runtime validation pass before
publication.

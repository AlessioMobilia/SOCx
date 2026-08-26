# SOCx 1.7.1

This patch makes generated IOC intelligence easier to scan while preserving
the evidence analysts need for triage and investigation.

## Compact AbuseIPDB intelligence

- Verbose per-report comments and reporter metadata no longer expand every IP
  result into a long history.
- Total reports, distinct reporters, confidence score and the most recent
  report date remain available.
- Recent AbuseIPDB activity is summarized into the three most frequent named
  categories, with the remaining category count shown when needed.

## Provider agreement and conflicts

- Matching Country and ASN values are consolidated into one field that reports
  how many providers confirm the value.
- Conflicting Country or ASN values remain source-attributed instead of being
  silently deduplicated.
- Each conflicting provider value is rendered on its own line in Raw intel,
  Quick facts, copied reports and exports.

## Quick facts and validation

- Quick facts keeps its configured initial limit and prioritizes actionable
  risk signals over neutral technical detail; additional information remains
  available through the existing expandable control.
- Regression coverage enforces the initial display limit, risk-field priority,
  compact category lists, provider consensus and multiline conflicts.

## Validation

The complete test suite, TypeScript validation, Chrome and Edge Manifest V3
builds, Firefox Manifest V2 build, and generated-manifest validation pass before
publication.

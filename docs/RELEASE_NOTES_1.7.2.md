# SOCx 1.7.2

- Smart formatting preserves embedded assignments in quoted logfmt values and
  distinguishes field separators from colons in URLs, IPv6 and timestamps.
- JSON selection formatting preserves meaningful preformatted whitespace and
  no longer extracts invisible `data-json` or `data-raw` attribute payloads.
- Quick facts show six entries initially; remaining facts stay expandable.
  Long values wrap in full within the panel, including expanded details.
- IOC clipboard reports and exports contain the same fields as before.
- Compatible development dependency security updates and 20 additional
  regression tests strengthen the formatting and report presentation paths.

No permissions, provider defaults or data-collection declarations changed.

Validation details and remaining development dependency findings are recorded
in [the code review](CODE_REVIEW_2026-09-06.md).

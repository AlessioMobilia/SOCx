# Code review — 2026-09-06

## Scope

Automated verification covers the full existing test suite, TypeScript and the
three supported production builds. Manual source review focused on selection
capture and smart formatting, unified reports and clipboard boundaries, query
pack validation/rendering, provider requests/cache, confirmation messaging,
IOC tab opening and export code. This is not an exhaustive security assessment
of third-party services or a live authenticated test of every extension flow.

## Corrections

- Smart formatting no longer treats assignments inside quoted logfmt values as
  separate fields; escaped quotes and apostrophes inside unquoted values have
  regression coverage.
- Single key/value lines select the first separator, preserving URL, IPv6,
  clock and command values containing the other separator.
- JSON extraction no longer reads invisible `data-json` or `data-raw` payloads
  in the semantic fallback.
- Frozen visual selections retain preformatted whitespace for JSON parsing.
  Ordinary visual label/value inference continues to use normalized text.
- Quick facts default to six entries, as explicitly approved by the user.
  Existing risk ordering and the additional-facts disclosure remain in place.
  Long values wrap within the panel in both initial and expanded views.
- Zero initial facts no longer hides the disclosure. Non-finite count inputs
  fall back to the default, while every fact remains accessible.
- IOC report generation, copied fields and exports have not been extended.
  Component tests verify that Copy still receives the full existing report.
- Compatible dependency overrides update Browserslist to 4.28.7, fflate to
  0.8.3 and postcss-selector-parser to 6.1.3.

## Validation

- Baseline: 420 tests passed; one optional external catalogue audit skipped.
- Updated suite: 440 tests passed; the same optional catalogue audit skipped.
- `pnpm verify` passed, including TypeScript, Chrome/Edge/Firefox production
  builds and validation of manifests, referenced files and runtime bundles.
  Plasmo's optional package-version lookup reported transient registry network
  errors; bundling and the final validation completed successfully.
- Browser layout inspection used the actual React report rendered with project
  Tailwind CSS and synthetic long, unbroken provider/error values. At viewport
  widths 360, 768 and 1280 px there was no horizontal page overflow; expanding
  additional facts at 360 px retained full values within the panel.
- The existing global `body` minimum width is 360 px; at 320 px the page still
  requires horizontal scrolling. That global layout contract was not changed.
- Live extension installation, authenticated provider requests and manual
  Firefox/Edge interaction were not performed.

## Dependency security

`pnpm audit --prod` reported no known vulnerabilities. The complete audit went
from seven advisories to three, all in development dependencies:

| Dependency | Severity | Remaining issue |
| --- | --- | --- |
| `@parcel/reporter-dev-server` 2.9.3 | Moderate | Development-server origin validation ([advisory](https://github.com/advisories/GHSA-qm9p-f9j5-w83w)) |
| `image-size` 0.5.5 through Less | High | ICNS parser denial of service ([advisory](https://github.com/advisories/GHSA-w3rx-r6r6-pgpr)) |
| `image-size` 0.5.5 through Less | High | JXL/HEIF parser denial of service ([advisory](https://github.com/advisories/GHSA-5p2g-fcmc-qvqq)) |

The remaining fixes require a separately assessed toolchain migration or a
compatible backport. User approval for the wider migration was requested;
no incompatible Parcel/image-size override has been applied. In particular,
do not substitute a newer Parcel release underneath Plasmo without validating
the framework integration. Avoid processing untrusted images with affected
development tooling and browsing untrusted sites while its dev server runs.

Installation also reports the pre-existing `htmlnano`/`svgo` peer mismatch
(`htmlnano` expects svgo 3, its resolved dependency is svgo 2). The direct svgo
dependency and existing overrides were not broadly rewritten.

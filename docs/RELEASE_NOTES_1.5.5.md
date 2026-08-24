# SOCx 1.5.5

This patch removes repeated indicators from intelligence summaries and exports.

## VirusTotal file hashes

VirusTotal file summaries now show MD5, SHA1 and SHA256 together. When the
generic IOC is the same value as one of these hashes, only the explicitly
labelled hash is included.

The same identity-aware rule is applied to other compact intelligence output
and supported service pages. It recognizes equivalent raw and defanged URLs,
removes exact field duplicates, and keeps equal values when they belong to
different semantic sections.

## Exports

Per-engine CSV and XLSX exports now share one table builder. VirusTotal,
AbuseIPDB and NVD rows match their headers and no longer receive an extra IOC
column in addition to the engine's own IOC, IP or CVE field. For VirusTotal
file rows, the generic IOC cell is omitted in favor of MD5, SHA1 and SHA256.

## Validation

The complete test suite, type checking, Chrome and Edge Manifest V3 packaging,
Firefox Manifest V2 packaging, manifest/runtime validation and Firefox linting
pass before release.

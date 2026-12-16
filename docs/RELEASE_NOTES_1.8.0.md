# SOCx 1.8.0

- Add personal queries in Options or import Markdown, plain text, query files
  and JSON packs. Imported JSON templates retain their IOC batch limits,
  labels, MITRE IDs and reference links.
- Search across query names, descriptions and bodies using prefixes or quoted
  phrases. Results match all search terms and are ranked by relevance.
- Review subnet reports by confidence threshold and see which IP was sampled
  for attribution. Changing the input or closing the tab cancels unused checks.
- Isolate cached results by provider credential, restrict authenticated catalog
  requests to the configured origin and improve handling of provider data in
  tooltips and CSV exports.

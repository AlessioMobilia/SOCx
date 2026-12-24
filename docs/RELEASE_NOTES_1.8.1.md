# SOCx 1.8.1

- Keep indicators inside the string or regular expression that contains them,
  so a quote in a URL can no longer change a generated query or command.
- Keep the conditions of a query correct when several indicator types are
  merged, and never leave a quote open.
- Improve the recognition of ASN, IPv6 and private addresses, and correct the
  VirusTotal, AlienVault and Robtex links. Private addresses are not looked up.
- Ignore clicks simulated by a page and exclude password fields from selection
  tools. The context menu also works on text without indicators.
- Prevent simultaneous changes to query sources from overwriting each other.
  Limit downloads to 4 MB and refuse redirects from HTTPS to HTTP.

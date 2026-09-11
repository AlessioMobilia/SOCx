# SOCx 1.7.4

- Fix extra quotation marks in API keys after settings export and import.
- Preserve the original types of all exported settings, including preferences,
  services, subnet prefixes and query packs.
- Import original v1 backups by decoding their storage serialization layer.
- Reject invalid top-level setting types before replacing configuration.

To restore settings affected by the previous importer, import the original
backup again after updating. New backups use `socx.settings/v2`.

Validation: 472 tests passed, one optional catalogue audit skipped, TypeScript,
Chrome/Edge/Firefox builds and generated bundle validation passed. Manual browser
testing was not performed for this change.

Publication runs locally; artifacts and store responses are retained in
`dist/releases/1.7.4`. Submission does not imply public availability.

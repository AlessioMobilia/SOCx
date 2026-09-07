# SOCx 1.7.3

- Preserve highlighted JSON whitespace and adjacent HTML fragments in SIEM values.
- Improve whole-table, ARIA grid and open Shadow DOM selection extraction.
- Retain command continuations, mixed text and empty edge cells in TSV data.
- Format only the selected substring in active inputs and textareas.
- Keep the previous key/value output for a single selected two-column row.

IOC-check clipboard fields, permissions and data-collection declarations are
unchanged. Validation: 464 tests passed, one optional test skipped, TypeScript,
three browser builds and build validation passed; 17 browser checks passed.
See [coverage and limitations](SMART_FORMATTING_REGRESSIONS.md).

Publication is initiated locally without GitHub Actions. Store acceptance and
availability are separate from starting the submission; local logs are kept in
`dist/releases/1.7.3`.

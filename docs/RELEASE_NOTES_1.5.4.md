# SOCx 1.5.4

This patch improves smart formatting for structured security-product panels
and makes new queries easier to create in the rule builder.

## Multi-value smart formatting

Explicit label and value containers are now read from their DOM structure
instead of flattened text. A field with several block values therefore remains
one field, with its values kept in order, and following fields no longer shift
into the wrong key/value pairing. Action buttons and hidden helper content are
still removed.

Two-column formatting now distinguishes relational tables from property rows.
Complete tables and ARIA grids with real headers remain Markdown tables, while
explicit property layouts and selected key/value rows retain aligned
key/value output. Spanning table titles are treated as context rather than as
column headers.

Regression coverage includes the supplied Defender multi-value layouts and the
previous external matrices for Sentinel virtualized grids, Azure property
panels, AbuseIPDB tables and Splunk results.

## Query builder

The creation form now has persistent labels for query metadata, IOC bindings,
variables and the query body. Indicator bindings expose field, operator and
table names in a structured row, while every variable has clearly separated ID,
display label, control type, default and allowed options.

Variable rows use a stable React identity, so typing in a variable ID no longer
recreates the input or drops the caret after each character. The live preview
remains visible while scrolling on desktop and the form avoids horizontal
overflow on narrow screens.

## Validation

The complete test suite, type checking, Chrome and Edge Manifest V3 packaging,
Firefox Manifest V2 packaging, manifest/runtime validation and interactive
desktop/mobile builder checks pass before release.

# SOCx 1.5.6

This patch fixes smart formatting for structured fields that contain multiple
selected values.

## Multi-value fields

Smart formatting now keeps every value in fields such as Defender's IP address
details. For example, private and public addresses are both emitted under the
`Indirizzi IP` key instead of the entire field being discarded.

Selection matching ignores separators inserted by the formatter while still
requiring the key and complete value to be present in the selected visual
content. This preserves the existing protection against including unselected
page data.

## Validation

The complete test suite, type checking, Chrome and Edge Manifest V3 packaging,
Firefox Manifest V2 packaging, and manifest/runtime validation pass before
release.

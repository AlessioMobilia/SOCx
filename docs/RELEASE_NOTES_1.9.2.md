# SOCx 1.9.2

- Keep one shared definition for a Markdown parameter that has both a default
  and a note, instead of an internal copy for each query that uses it.
- Keep the quotes written around a `<name|raw>` parameter. Earlier versions
  removed them, so `host="<host|raw>"` became `host=srv-1`.

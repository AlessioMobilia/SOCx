# SOCx 1.6.0

This release unifies IOC and hunting query-source configuration while keeping
existing installations and cached query libraries intact.

## One query-source list

Query packs are now configured in one Options section. A source URL can point
to an IOC pack, an indicator-free hunting pack, or a catalogue index containing
both kinds. One shared technology selection controls everything imported from
that source.

The preconfigured SOCx community catalogue is presented as one source instead
of two kind-specific entries.

## Automatic migration

Existing custom links retain their URL, label, enabled state, access token and
technology selection when SOCx updates. Their previously cached packs remain
available if the first refresh after the update cannot reach the source.

The two historical community-source rows are consolidated automatically. Their
IOC and hunting caches are merged under the surviving source before the old row
is removed, preventing either library from disappearing during the migration.

## Validation

The migration and mixed-catalogue import paths have dedicated regression tests.
The complete test suite, type checking, Chrome and Edge Manifest V3 packaging,
Firefox Manifest V2 packaging, catalogue audit, Firefox static linting, and
manifest/runtime validation pass before release.

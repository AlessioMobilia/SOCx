import { describe, expect, it } from "vitest"

import { buildGroupTree } from "./groups"
import { validateQueryPack, type QueryPack } from "./packSchema"
import { entriesFromTree } from "./palette"
import {
  ALL_FILTERS,
  applyPaletteFilters,
  buildFacets,
  collectFacetDefinitions,
  dialectChipLabel,
  entrySourceKey,
  rankEntries,
  resolveEntryLabels,
  type PaletteFilterState
} from "./paletteFilters"
import { bundledDialectMap } from "./render"

const knownDialects = new Set(bundledDialectMap().keys())

const makePack = (overrides: Record<string, unknown> = {}): QueryPack => {
  const result = validateQueryPack(
    {
      schema: "socx.querypack/v1",
      id: "defender-pack",
      kind: "ioc",
      name: "Defender",
      dialect: "kql",
      groups: [{ id: "network", label: "Network" }],
      templates: [
        {
          id: "connections",
          name: "Network connections",
          description: "Outbound sessions towards the indicators",
          group: "network",
          byType: { IP: { field: "RemoteIP", op: "in~" } },
          body: "DeviceNetworkEvents | where {{field}} {{op}} ({{iocs}})"
        }
      ],
      ...overrides
    },
    { knownDialects }
  )
  if (!result.ok) {
    throw new Error(result.errors.map((error) => error.message).join("; "))
  }
  return result.value
}

const splunkPack = makePack({
  id: "splunk-pack",
  name: "Splunk",
  dialect: "spl",
  groups: [{ id: "identity", label: "Identity" }],
  facets: [{ id: "customer", label: "Customer" }],
  labels: { customer: "ACME" },
  templates: [
    {
      id: "logons",
      name: "Failed logons",
      description: "Authentication failures per account",
      group: "identity",
      labels: { customer: ["Globex"] },
      byType: { IP: { field: "src_ip", op: "IN" } },
      body: "index=auth src_ip IN ({{iocs}})"
    }
  ]
})

const entries = entriesFromTree(
  buildGroupTree([
    { ...makePack(), sourceId: "a", sourceLabel: "Defender catalogue" },
    { ...splunkPack, sourceId: "b", sourceLabel: "Security team queries" }
  ])
)

const withFilters = (
  patch: Partial<PaletteFilterState>
): PaletteFilterState => ({
  ...ALL_FILTERS,
  labels: {},
  ...patch
})

describe("deep search", () => {
  it("finds a template by a field name that only appears inside the query", () => {
    const found = rankEntries(entries, "DeviceNetworkEvents")
    expect(found).toHaveLength(1)
    expect(found[0].template.id).toBe("connections")
  })

  it("finds a template by its description", () => {
    expect(rankEntries(entries, "Authentication failures")[0].template.id).toBe(
      "logons"
    )
  })

  it("ranks a title match above a match inside the query text, even when starred", () => {
    const bodyMatch = entries.find((entry) => entry.template.id === "logons")!
    const titleMatch = {
      ...entries[0],
      key: "title-match",
      template: { ...entries[0].template, name: "Look up src_ip" }
    }
    const ranked = applyPaletteFilters(
      [bodyMatch, titleMatch],
      withFilters({ search: "src_ip" }),
      [bodyMatch.key]
    )
    expect(ranked.entries.map(({ key }) => key)).toEqual([
      titleMatch.key,
      bodyMatch.key
    ])
    expect(ranked.favoriteCount).toBe(1)
  })

  it("requires every space separated term to match", () => {
    expect(rankEntries(entries, "logons Globex")).toHaveLength(1)
    expect(rankEntries(entries, "logons Initech")).toHaveLength(0)
    expect(
      rankEntries(
        entries,
        "network connections outbound sessions towards indicators impossible"
      )
    ).toHaveLength(0)
  })

  it("supports exact phrases and preserves technical identifiers", () => {
    expect(rankEntries(entries, '"failed logons"')[0].template.id).toBe(
      "logons"
    )
    expect(rankEntries(entries, '"logons failed"')).toHaveLength(0)
    expect(rankEntries(entries, "logons failed")[0].template.id).toBe("logons")
    expect(rankEntries(entries, "remote ip")[0].template.id).toBe("connections")
    expect(rankEntries(entries, "a")).toHaveLength(0)
  })

  it("handles accents and ignores incidental links and generic placeholders", () => {
    const entry = {
      ...entries[0],
      template: {
        ...entries[0].template,
        name: "Autenticación",
        reference: "https://example.test/unrelated",
        open: "https://example.test/irrelevant"
      }
    }
    expect(rankEntries([entry], "autenticacion")).toEqual([entry])
    for (const query of ["unrelated", "irrelevant", "iocs", "ntwk"]) {
      expect(rankEntries([entry], query)).toEqual([])
    }
  })

  it("still returns everything for an empty query", () => {
    expect(rankEntries(entries, "   ")).toHaveLength(entries.length)
  })
})

describe("custom facets", () => {
  it("merges pack wide labels with the template's own", () => {
    const entry = entries.find((row) => row.template.id === "logons")!
    expect(resolveEntryLabels(entry).customer).toEqual(["ACME", "Globex"])
  })

  it("collects the dimensions the packs declare", () => {
    expect(collectFacetDefinitions(entries)).toEqual([
      { id: "customer", label: "Customer" }
    ])
  })

  it("filters on a declared label", () => {
    const outcome = applyPaletteFilters(
      entries,
      withFilters({ labels: { customer: "Globex" } })
    )
    expect(outcome.entries.map((entry) => entry.template.id)).toEqual([
      "logons"
    ])
  })

  it("offers every value of a facet even while one is selected", () => {
    const facets = buildFacets(
      entries,
      withFilters({ labels: { customer: "Globex" } })
    )
    expect(
      facets.custom[0].options.map((option) => option.value).sort()
    ).toEqual(["ACME", "Globex"])
  })
})

describe("built-in facets", () => {
  it("keeps every option on screen and moves the counts instead", () => {
    const facets = buildFacets(entries, withFilters({ dialect: "spl" }))
    expect(facets.dialects.map((option) => option.value).sort()).toEqual([
      "kql",
      "spl"
    ])
    // The categories of the other language stay listed, counting zero, so the
    // filter row never rearranges itself under the pointer.
    expect(facets.groups).toEqual([
      { value: "Identity", label: "Identity", title: undefined, count: 1 },
      { value: "Network", label: "Network", title: undefined, count: 0 }
    ])
  })

  it("orders the two libraries before anything else", () => {
    const facets = buildFacets(entries, withFilters({}))
    expect(facets.kinds.map((option) => option.value)).toEqual([
      "ioc",
      "standard"
    ])
  })

  it("keeps only the selected language in the result list", () => {
    const outcome = applyPaletteFilters(
      entries,
      withFilters({ dialect: "kql" })
    )
    expect(outcome.entries.map((entry) => entry.template.id)).toEqual([
      "connections"
    ])
  })

  it("lists and filters repository sources independently from language", () => {
    const splunkEntry = entries.find((entry) => entry.pack.name === "Splunk")!
    const sourceKey = entrySourceKey(splunkEntry)
    const facets = buildFacets(entries, withFilters({ source: sourceKey }))

    expect(facets.sources.map((option) => option.label).sort()).toEqual([
      "Defender catalogue",
      "Security team queries"
    ])
    expect(
      applyPaletteFilters(
        entries,
        withFilters({ source: sourceKey })
      ).entries.map((entry) => entry.pack.name)
    ).toEqual(["Splunk"])
  })

  it("groups the two built-in community catalogues as one source", () => {
    const communityEntries = entriesFromTree(
      buildGroupTree([
        { ...makePack(), sourceId: "community-ioc", sourceBuiltIn: true },
        {
          ...splunkPack,
          sourceId: "community-hunting",
          sourceBuiltIn: true
        }
      ])
    )
    const facets = buildFacets(communityEntries, withFilters({}))

    expect(facets.sources).toEqual([
      {
        value: "socx-community",
        label: "SOCx community packs",
        title: "SOCx community packs",
        count: 2
      }
    ])
  })

  it("labels a dialect chip with its id", () => {
    expect(dialectChipLabel("es-kql")).toBe("ES-KQL")
    expect(dialectChipLabel("unknown")).toBe("Other")
  })
})

describe("favorites", () => {
  const favoriteKey = entries.find(
    (entry) => entry.template.id === "logons"
  )!.key

  it("hoists starred queries to the top", () => {
    const outcome = applyPaletteFilters(entries, withFilters({}), [favoriteKey])
    expect(outcome.favoriteCount).toBe(1)
    expect(outcome.entries[0].template.id).toBe("logons")
  })

  it("restricts the list when the favorites filter is on", () => {
    const outcome = applyPaletteFilters(
      entries,
      withFilters({ favoritesOnly: true }),
      [favoriteKey]
    )
    expect(outcome.entries.map((entry) => entry.template.id)).toEqual([
      "logons"
    ])
  })

  it("counts the starred entries that pass the other filters", () => {
    const facets = buildFacets(entries, withFilters({ dialect: "kql" }), [
      favoriteKey
    ])
    expect(facets.favorites).toBe(0)
  })
})

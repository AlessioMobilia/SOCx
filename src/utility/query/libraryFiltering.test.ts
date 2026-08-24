import { beforeEach, describe, expect, it, vi } from "vitest"

const store = new Map<string, unknown>()

vi.mock("@plasmohq/storage", () => ({
  Storage: class {
    async get<T>(key: string): Promise<T | undefined> {
      return store.get(key) as T | undefined
    }
    async set(key: string, value: unknown): Promise<void> {
      store.set(key, value)
    }
    async remove(key: string): Promise<void> {
      store.delete(key)
    }
    async getAll(): Promise<Record<string, unknown>> {
      return Object.fromEntries(store)
    }
  }
}))

const { loadLibrary, QUERY_PACK_CACHE_KEY, readPackSources } =
  await import("./registry")
const {
  COMMUNITY_SOURCE_ID,
  LEGACY_COMMUNITY_STANDARD_SOURCE_ID,
  QUERY_PACK_SOURCES_KEY
} = await import("./packSources")

const pack = (id: string, dialect: string) => ({
  schema: "socx.querypack/v1",
  id,
  kind: "ioc",
  name: id,
  dialect,
  templates: [
    {
      id: "t",
      name: "T",
      requiresIocs: true,
      byType: { IP: { field: "f", op: "in" } },
      body: "| where {{field}} {{op}} ({{iocs}})"
    }
  ]
})

const seed = (dialects?: string[]) => {
  store.clear()
  store.set(QUERY_PACK_SOURCES_KEY, [
    {
      id: "team",
      label: "Security team catalogue",
      url: "https://example.test/index.json",
      kind: "ioc",
      enabled: true,
      dialects
    }
  ])
  store.set(QUERY_PACK_CACHE_KEY, {
    team: {
      sourceId: "team",
      fetchedAt: 0,
      hash: "x",
      packs: [pack("kql-pack", "kql"), pack("spl-pack", "spl")]
    }
  })
}

const loadedPackIds = async () =>
  (await loadLibrary()).packs.map((entry) => entry.id).sort()

describe("technology selection applied to the library", () => {
  beforeEach(() => store.clear())

  it("serves every cached pack when nothing is selected", async () => {
    seed(undefined)
    expect(await loadedPackIds()).toEqual(["kql-pack", "spl-pack"])
    seed([])
    expect(await loadedPackIds()).toEqual(["kql-pack", "spl-pack"])
  })

  it("attaches the configured source identity to every loaded pack", async () => {
    seed()
    const loaded = await loadLibrary()

    expect(loaded.packs).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          sourceId: "team",
          sourceLabel: "Security team catalogue",
          sourceBuiltIn: false
        })
      ])
    )
  })

  it("hides the languages the source no longer imports", async () => {
    seed(["kql"])
    expect(await loadedPackIds()).toEqual(["kql-pack"])
  })

  it("brings a language back as soon as it is selected again", async () => {
    seed(["kql"])
    expect(await loadedPackIds()).toEqual(["kql-pack"])

    // Widening the selection must not wait for a refresh when the pack is
    // still in the cache.
    store.set(QUERY_PACK_SOURCES_KEY, [
      {
        id: "team",
        url: "https://example.test/index.json",
        kind: "ioc",
        enabled: true,
        dialects: ["kql", "spl"]
      }
    ])
    expect(await loadedPackIds()).toEqual(["kql-pack", "spl-pack"])
  })

  it("keeps a disabled source out regardless of its selection", async () => {
    seed(["kql"])
    store.set(QUERY_PACK_SOURCES_KEY, [
      {
        id: "team",
        url: "https://example.test/index.json",
        kind: "ioc",
        enabled: false,
        dialects: ["kql"]
      }
    ])
    expect(await loadedPackIds()).toEqual([])
  })
})

describe("legacy query source migration", () => {
  beforeEach(() => store.clear())

  it("keeps every custom link and its settings while removing the kind split", async () => {
    store.set(QUERY_PACK_SOURCES_KEY, [
      {
        id: "legacy-ioc",
        url: "https://example.test/ioc.json",
        kind: "ioc",
        enabled: true,
        label: "Existing IOC link",
        token: "secret",
        dialects: ["kql"],
        pinnedHash: "old-kind-specific-pin"
      },
      {
        id: "legacy-hunting",
        url: "https://example.test/hunting.json",
        kind: "standard",
        enabled: false,
        label: "Existing hunting link"
      }
    ])

    const sources = await readPackSources()

    expect(sources).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: "legacy-ioc",
          url: "https://example.test/ioc.json",
          enabled: true,
          label: "Existing IOC link",
          token: "secret",
          dialects: ["kql"]
        }),
        expect.objectContaining({
          id: "legacy-hunting",
          url: "https://example.test/hunting.json",
          enabled: false,
          label: "Existing hunting link"
        })
      ])
    )
    expect(sources.some((source) => "kind" in source)).toBe(false)
    expect(
      sources.find((source) => source.id === "legacy-ioc")?.pinnedHash
    ).toBe(undefined)
  })

  it("collapses the old community rows and preserves both cached libraries", async () => {
    const huntingPack = {
      ...pack("hunting-pack", "kql"),
      kind: "standard",
      templates: [
        {
          id: "hunt",
          name: "Hunt",
          requiresIocs: false,
          body: "DeviceEvents"
        }
      ]
    }
    store.set(QUERY_PACK_SOURCES_KEY, [
      {
        id: COMMUNITY_SOURCE_ID,
        url: "https://example.test/index.json",
        kind: "ioc",
        enabled: true,
        builtIn: true,
        dialects: ["kql"]
      },
      {
        id: LEGACY_COMMUNITY_STANDARD_SOURCE_ID,
        url: "https://example.test/index.json",
        kind: "standard",
        enabled: false,
        builtIn: true,
        dialects: ["spl"]
      }
    ])
    store.set(QUERY_PACK_CACHE_KEY, {
      [COMMUNITY_SOURCE_ID]: {
        sourceId: COMMUNITY_SOURCE_ID,
        fetchedAt: 1,
        hash: "ioc-pin",
        packs: [pack("ioc-pack", "kql")]
      },
      [LEGACY_COMMUNITY_STANDARD_SOURCE_ID]: {
        sourceId: LEGACY_COMMUNITY_STANDARD_SOURCE_ID,
        fetchedAt: 2,
        hash: "hunting-pin",
        packs: [huntingPack]
      }
    })

    const sources = await readPackSources()
    const cached = store.get(QUERY_PACK_CACHE_KEY) as Record<
      string,
      { packs: Array<{ id: string }> }
    >

    expect(sources).toHaveLength(1)
    expect(sources[0]).toEqual(
      expect.objectContaining({
        id: COMMUNITY_SOURCE_ID,
        enabled: true,
        dialects: ["kql", "spl"]
      })
    )
    expect(
      cached[COMMUNITY_SOURCE_ID].packs.map((entry) => entry.id).sort()
    ).toEqual(["hunting-pack", "ioc-pack"])
    expect(cached[LEGACY_COMMUNITY_STANDARD_SOURCE_ID]).toBeUndefined()
  })
})

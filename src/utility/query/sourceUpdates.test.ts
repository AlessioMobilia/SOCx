import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { PackSource } from "./packSources"

const store = new Map<string, unknown>()

vi.mock("@plasmohq/storage", () => ({
  Storage: class {
    async get(key: string) {
      return structuredClone(store.get(key))
    }
    async set(key: string, value: unknown) {
      store.set(key, structuredClone(value))
    }
  }
}))

const { default: handler } =
  await import("../../background/messages/query-sources")
const { fetchSource, MAX_SOURCE_BYTES, QUERY_PACK_CACHE_KEY } =
  await import("./registry")
const { QUERY_PACK_SOURCES_KEY } = await import("./packSources")

const packFor = (id: string) => ({
  schema: "socx.querypack/v1",
  id,
  kind: "standard",
  name: id,
  dialect: "kql",
  templates: [{ id: "t", name: "T", requiresIocs: false, body: "T | take 1" }]
})

const send = async (body: unknown) => {
  const respond = vi.fn()
  await handler({ name: "query-sources", body } as never, { send: respond })
  return respond.mock.calls[0][0]
}

const row = (id: string) => ({
  id,
  label: id,
  url: `https://example.test/${id}.json`,
  enabled: true
})

// The built-in community catalogue is always added back to the list.
const custom = (sources: PackSource[]) =>
  sources.filter((source) => !source.builtIn)

describe("query source updates", () => {
  beforeEach(() => {
    store.clear()
    store.set(QUERY_PACK_SOURCES_KEY, [row("one"), row("two")])
  })
  afterEach(() => vi.unstubAllGlobals())

  it("keeps changes made while a refresh is downloading", async () => {
    let release = () => {}
    const gate = new Promise<void>((resolve) => (release = resolve))
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        await gate
        return new Response(
          JSON.stringify(packFor(url.match(/(\w+)\.json/)![1]))
        )
      })
    )

    const refresh = send({ action: "refresh" })
    await send({ action: "update", id: "one", patch: { label: "Renamed" } })
    await send({ action: "remove", id: "two" })
    release()
    const { sources } = await refresh

    expect(custom(sources)).toEqual([
      expect.objectContaining({
        id: "one",
        label: "Renamed",
        lastStatus: "ok"
      })
    ])
    expect(store.get(QUERY_PACK_SOURCES_KEY)).toEqual(sources)
    // The download of the removed source must not leave its packs behind.
    expect(store.get(QUERY_PACK_CACHE_KEY)).toHaveProperty("one")
    expect(store.get(QUERY_PACK_CACHE_KEY)).not.toHaveProperty("two")
  })

  it("keeps every cache entry when two sources finish together", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async (url: string) =>
          new Response(JSON.stringify(packFor(url.match(/(\w+)\.json/)![1])))
      )
    )
    await Promise.all([
      send({ action: "refresh", id: "one" }),
      send({ action: "refresh", id: "two" })
    ])
    expect(
      Object.keys(store.get(QUERY_PACK_CACHE_KEY) as object).sort()
    ).toEqual(["one", "two"])
  })

  it("stops reading a file that is too large", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("x".repeat(MAX_SOURCE_BYTES + 1)))
    )
    const outcome = await fetchSource(row("one"))
    expect(outcome.status).toBe("error")
    expect(outcome.message).toMatch(/larger than/)
  })

  it("rejects a redirect from HTTPS to plain HTTP", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        const response = new Response(JSON.stringify(packFor("one")))
        Object.defineProperty(response, "url", {
          value: "http://example.test/one.json"
        })
        return response
      })
    )
    const outcome = await fetchSource(row("one"))
    expect(outcome.status).toBe("error")
    expect(outcome.message).toMatch(/plain HTTP/)
  })
})

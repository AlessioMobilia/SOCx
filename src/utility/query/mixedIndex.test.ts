import { afterEach, describe, expect, it, vi } from "vitest"

import { fetchSource, MAX_INDEX_FILES } from "./registry"

const root = "https://raw.githubusercontent.com/team/hunts/main/"
const fence = "```"

const jsonPack = (id: string) =>
  JSON.stringify({
    schema: "socx.querypack/v1",
    id,
    kind: "standard",
    name: id,
    dialect: "kql",
    templates: [{ id: "q", name: id, requiresIocs: false, body: "T" }]
  })

const query = (name: string, dialect = "kql", extra = "") =>
  `## ${name}\n- Tags: ${name.toLowerCase()}\n${fence}${dialect}\nT | take 1\n${fence}\n${extra}`

const load = async (
  index: Record<string, unknown>,
  files: Record<string, string>,
  source: Record<string, unknown> = {}
) => {
  const served: Record<string, string> = {
    "index.json": JSON.stringify({ schema: "socx.packindex/v1", ...index }),
    ...files
  }
  const fetchMock = vi.fn(async (url: string) => {
    const body = served[String(url).replace(root, "")]
    return body === undefined
      ? new Response("", { status: 404 })
      : new Response(body)
  })
  vi.stubGlobal("fetch", fetchMock)
  const outcome = await fetchSource({
    id: "mixed",
    url: root + "index.json",
    enabled: true,
    ...source
  })
  return {
    ...outcome,
    names: outcome.packs?.flatMap((pack) =>
      pack.templates.map(({ name }) => name)
    ),
    fetched: fetchMock.mock.calls.map(([url]) => url.replace(root, ""))
  }
}

afterEach(() => vi.unstubAllGlobals())

describe("an index that lists JSON and Markdown files", () => {
  it("needs only the path of a Markdown file, in any folder", async () => {
    const result = await load(
      {
        packs: [
          {
            id: "one",
            kind: "standard",
            dialect: "kql",
            path: "packs/a/one.json"
          },
          { path: "hunting/windows/logon.md" },
          "hunting/cloud/deep/azure.md",
          { path: "queries/proxy.spl" },
          "packs/b/two.json"
        ]
      },
      {
        "packs/a/one.json": jsonPack("one"),
        "packs/b/two.json": jsonPack("two"),
        "hunting/windows/logon.md": query("Logon"),
        "hunting/cloud/deep/azure.md": query("Azure"),
        "queries/proxy.spl": "index=proxy"
      }
    )
    expect(result.message).toBeUndefined()
    expect(result.status).toBe("ok")
    expect(result.names?.sort()).toEqual([
      "Azure",
      "Logon",
      "one",
      "proxy",
      "two"
    ])
    const logon = result.packs?.find((pack) =>
      pack.templates.some(({ name }) => name === "Logon")
    )
    expect(logon).toMatchObject({
      kind: "standard",
      verified: false,
      templates: [{ tags: ["logon"] }]
    })
  })

  it("lets the file decide its languages and its kind", async () => {
    const markdown = `# Mixed\n${query("A")}${query("B", "spl")}## C\n| Indicator | Field | Operator |\n|---|---|---|\n| IP | a | in |\n\n${fence}kql\nT | where {{field}} {{op}} ({{iocs}})\n${fence}`
    const index = {
      packs: [{ id: "x", kind: "ioc", dialect: "xql", path: "a.md" }]
    }
    const all = await load(index, { "a.md": markdown })
    expect(
      all.packs?.map(({ kind, dialect }) => `${kind} ${dialect}`).sort()
    ).toEqual(["ioc kql", "standard kql", "standard spl"])
    const selected = await load(
      index,
      { "a.md": markdown },
      { dialects: ["spl"] }
    )
    expect(selected.names).toEqual(["B"])
  })

  it("applies the verification, labels and facets given by the index", async () => {
    const { packs } = await load(
      {
        facets: [{ id: "customer", label: "Customer" }],
        packs: [
          { path: "a.md", verified: true, labels: { customer: ["ACME"] } },
          "b.md"
        ]
      },
      {
        "a.md": query("A", "kql", "[b](b.md) [c](c.md)"),
        "b.md": query("B"),
        "c.md": query("C")
      }
    )
    expect(
      packs?.map(({ verified, labels, facets, templates: [{ name }] }) => [
        name,
        verified,
        labels,
        facets?.[0].id
      ])
    ).toEqual([
      ["A", true, { customer: ["ACME"] }, "customer"],
      ["B", false, undefined, "customer"],
      ["C", false, undefined, "customer"]
    ])
  })

  it("does not lose the labels of a listed file that another file links", async () => {
    const { packs, fetched } = await load(
      {
        packs: [
          { path: "a.md" },
          { path: "./b.md", labels: { customer: ["ACME"] } }
        ]
      },
      { "a.md": query("A", "kql", "[b](b.md)"), "b.md": query("B") }
    )
    expect(packs?.map(({ labels }) => labels)).toEqual([
      undefined,
      { customer: ["ACME"] }
    ])
    expect(fetched).toEqual(["index.json", "a.md", "b.md"])
  })

  it("reads a file once even when it is listed twice", async () => {
    const { names, fetched } = await load(
      { packs: ["a.md", { path: "a.md" }], includes: ["a.md"] },
      { "a.md": query("A") }
    )
    expect(names).toEqual(["A"])
    expect(fetched).toEqual(["index.json", "a.md"])
  })

  it("reports a wrong query count and an unreadable query without failing", async () => {
    const result = await load(
      { packs: [{ path: "a.md", templates: 5 }] },
      { "a.md": `${query("A")}## Bad\n${fence}kql\n{{nope}}\n${fence}` }
    )
    expect(result.status).toBe("ok")
    expect(result.names).toEqual(["A"])
    expect(result.message).toMatch(/unknown placeholder/)
    expect(result.message).toMatch(/expects 5 queries, the file has 1 usable/)
  })

  it.each([
    [{ path: "empty.md" }, /empty\.md: no supported query/],
    [{ path: "missing.md" }, /404/],
    [{ path: "../secret.md" }, /unsafe/],
    [{ path: "https://other.example/a.md" }, /unsafe/],
    ["../secret.md", /unsafe/],
    ["//other.example/a.md", /unsafe/]
  ])("refuses the entry %j and says why", async (entry, message) => {
    const result = await load(
      { packs: ["good.md", entry] },
      { "good.md": query("Good"), "empty.md": "# Nothing here" }
    )
    expect(result.status).toBe("error")
    expect(result.message).toMatch(message)
  })

  it("still wants an id and a kind for a JSON entry", async () => {
    const files = { "a.json": jsonPack("a"), "good.md": query("Good") }
    const skipped = await load(
      { packs: [{ path: "a.json" }, "good.md"] },
      files
    )
    expect(skipped.names).toEqual(["Good"])
    expect(skipped.message).toMatch(/a\.json/)
    const refused = await load({ packs: [{ id: "a", path: "a.json" }] }, files)
    expect(refused.status).toBe("error")
  })

  it("keeps accepting a JSON pack stored with a text extension", async () => {
    const result = await load(
      { packs: [{ id: "a", kind: "standard", path: "a.txt" }] },
      { "a.txt": jsonPack("a") }
    )
    expect(result.packs?.map(({ id }) => id)).toEqual(["a"])
  })

  it("says when a bare path holds no query", async () => {
    const result = await load(
      { packs: ["good.md", "empty.md"] },
      { "good.md": query("Good"), "empty.md": "# Nothing here" }
    )
    expect(result.names).toEqual(["Good"])
    expect(result.message).toBe("empty.md: no query was imported")
  })

  it("respects the limit on the number of files", async () => {
    const files = Object.fromEntries(
      Array.from({ length: MAX_INDEX_FILES + 1 }, (_, n) => [
        `${n}.md`,
        query(`Q${n}`)
      ])
    )
    const result = await load(
      { packs: Object.keys(files).map((path) => ({ path })) },
      files
    )
    expect(result.status).toBe("error")
    expect(result.message).toMatch(/larger than/)
  })
})

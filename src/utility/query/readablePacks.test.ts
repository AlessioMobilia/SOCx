import { afterEach, describe, expect, it, vi } from "vitest"

import { rankEntries } from "./paletteFilters"
import { parseReadablePack } from "./readablePacks"
import { fetchSource } from "./registry"
import { bundledDialectMap, renderTemplate } from "./render"

const dialects = bundledDialectMap()
const knownDialects = new Set(dialects.keys())
const fence = "```"
const parse = (
  lines: string[],
  filename = "queries.md",
  fallbackDialect?: string
) =>
  parseReadablePack(lines.join("\n"), {
    filename,
    referenceUrl: `https://example.test/${filename}`,
    id: "fixture",
    knownDialects,
    fallbackDialect
  })

afterEach(() => vi.unstubAllGlobals())

describe("human-readable query collections", () => {
  it("skips queries that need indicators and says so", () => {
    const result = parse([
      "## Contacts",
      fence + "kql",
      "T | where IP in ({{iocs}})",
      fence,
      "## Plain",
      fence + "kql",
      "T | take 1",
      fence
    ])
    expect(result.packs[0].templates.map(({ name }) => name)).toEqual(["Plain"])
    expect(result.warnings).toEqual([
      "Line 2: add an Indicator table that names the field of each type"
    ])
  })

  it("indexes each Markdown query's introductory paragraph without borrowing other sections", () => {
    const {
      packs: [pack]
    } = parse([
      "# Hunts",
      "Catalogue introduction.",
      "## Accessi",
      "Controlla gli utenti falliti",
      "per un account esterno.",
      "",
      "[Reference](https://example.test/unrelated.kql)",
      fence + "kql",
      "SigninLogs | take 10",
      fence,
      "## Invii",
      "Controlla gli utenti sospesi.",
      fence + "kql",
      "AuditLogs | take 10",
      fence
    ])
    const entries = pack.templates.map((template) => ({
      key: template.id,
      path: [],
      template,
      pack
    }))
    expect(pack.templates[0].description).toBe(
      "Controlla gli utenti falliti per un account esterno."
    )
    expect(
      rankEntries(entries, "accessi falliti esterno").map((entry) => entry.key)
    ).toEqual(["accessi"])
    expect(rankEntries(entries, "falliti sospesi")).toEqual([])
    expect(rankEntries(entries, "catalogue unrelated")).toEqual([])
  })

  it("uses headings and labelled blocks and substitutes quoted and raw parameters", () => {
    const result = parse([
      "# Hunts",
      "## Users signing in",
      fence + "kusto",
      'SigninLogs | where UserPrincipalName == "<user_name>"',
      "  | where TimeGenerated > ago(<period|raw>) | take 20",
      fence,
      "## Fixed query",
      fence + "spl",
      "index=main | stats count by host",
      fence,
      fence + "bash",
      "echo documentation",
      fence
    ])
    expect(result.packs.map((pack) => pack.dialect)).toEqual(["kql", "spl"])
    expect(result.warnings).toEqual([])
    const [pack, spl] = result.packs
    expect(pack.name).toBe("Hunts")
    expect(pack.templates[0].name).toBe("Users signing in")
    expect(spl.templates[0].body).toBe("index=main | stats count by host")
    expect(pack.variables?.map((variable) => variable.id)).toEqual([
      "user-name",
      "period"
    ])
    const rendered = renderTemplate({
      pack,
      template: pack.templates[0],
      dialects,
      indicators: [],
      variables: { "user-name": 'analyst"example', period: "24h" }
    })
    expect(rendered.queries[0].text).toContain(
      String.raw`UserPrincipalName == "analyst\"example"`
    )
    expect(rendered.queries[0].text).toContain(
      "\n  | where TimeGenerated > ago(24h) | take 20"
    )
  })

  it("keeps literal brackets, comparisons, and regex group names", () => {
    const query = String.raw`Events | where score < 10 | extend hint="\<literal>" | extend pattern="(?<name>abc)"`
    const { packs } = parse([query], "events.kql")
    expect(packs[0].variables).toBeUndefined()
    expect(packs[0].templates[0].body).toBe(query.replace("\\<", "<"))
  })

  it("skips invalid sections and continues with subsequent queries", () => {
    const result = parse([
      "# Hunts",
      "## Invalid",
      fence + "kql",
      "SigninLogs | where {{unknown}}",
      fence,
      "## Unclosed",
      fence + "kql",
      "SigninLogs",
      "## Good",
      fence + "kql",
      "SigninLogs | take 5",
      fence,
      "## Good",
      "~~~kql",
      "SigninLogs | take 10",
      "~~~"
    ])
    expect(result.packs[0].templates.map(({ id }) => id)).toEqual([
      "good",
      "good-2"
    ])
    expect(result.warnings).toEqual(
      expect.arrayContaining([
        expect.stringContaining("unknown placeholder"),
        expect.stringContaining("unclosed query block")
      ])
    )
  })

  it("uses one selected technology for a text file and unlabelled Markdown blocks", () => {
    expect(parse(["SigninLogs"], "custom.txt").warnings[0]).toMatch(
      /single technology/
    )
    expect(parse(["SigninLogs"], "custom.txt", "kql").packs[0].dialect).toBe(
      "kql"
    )
    expect(
      parse([fence, "SigninLogs", fence], "custom.md", "kql").packs[0].dialect
    ).toBe("kql")
  })

  it("opens a GitHub README and follows its linked query files within the repository", async () => {
    const root = "https://raw.githubusercontent.com/team/hunts/HEAD/"
    const files: Record<string, string> = {
      [root + "README.md"]: [
        "# Hunts",
        "[Sign-ins](queries/signins.kql)",
        "[Broken](queries/missing.spl)",
        "[Outside](../../../other/repo/HEAD/query.kql)",
        "[External](https://other.example/query.kql)"
      ].join("\n"),
      [root + "queries/signins.kql"]: "SigninLogs | take 10"
    }
    const fetchMock = vi.fn(async (url: string) =>
      url in files
        ? new Response(files[url])
        : new Response("", { status: 404 })
    )
    vi.stubGlobal("fetch", fetchMock)
    const source = {
      id: "readable-fixture",
      url: "https://github.com/team/hunts",
      enabled: true
    }
    const result = await fetchSource(source)
    expect(result.status).toBe("ok")
    expect(result.packs?.[0].templates[0].body).toBe("SigninLogs | take 10")
    expect(result.message).toMatch(/missing\.spl/)
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      root + "README.md",
      root + "queries/signins.kql",
      root + "queries/missing.spl"
    ])
    expect(
      (await fetchSource({ ...source, pinnedHash: result.hash })).hash
    ).toBe(result.hash)
    files[root + "queries/signins.kql"] += "\n| take 5"
    expect(
      (await fetchSource({ ...source, pinnedHash: result.hash })).status
    ).toBe("changed")
  })
})

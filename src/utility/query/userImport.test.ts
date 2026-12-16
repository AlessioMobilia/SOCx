import { describe, expect, it } from "vitest"

import { buildPack } from "./builder"
import {
  addPersonalQuery,
  importPersonalQueryFile,
  importUserPackText
} from "./userImport"

const pack = {
  schema: "socx.querypack/v1",
  id: "local-ioc",
  kind: "ioc",
  name: "Local IOC",
  dialect: "kql",
  templates: [
    {
      id: "network",
      name: "Network",
      byType: { IP: { field: "RemoteIP", op: "in~" } },
      body: "DeviceNetworkEvents | where {{field}} {{op}} ({{iocs}})"
    }
  ]
}

describe("custom query file import", () => {
  it("retains template limits and metadata after saving and rebuilding a JSON pack", () => {
    const metadata = {
      maxItems: 2,
      labels: { platform: ["Windows"] },
      reference: "https://example.org/network",
      mitre: ["T1071"]
    }
    const input = {
      ...pack,
      templates: [{ ...pack.templates[0], ...metadata }]
    }
    const result = importUserPackText(JSON.stringify(input), [])
    expect(result.errors).toEqual([])
    const saved = JSON.parse(JSON.stringify(result.templates))
    const rebuilt = buildPack(saved, "ioc", { id: pack.id, name: pack.name })
    expect(rebuilt).toMatchObject({
      ok: true,
      pack: { templates: [metadata] }
    })
  })

  it("imports a valid pack into the personal library", () => {
    const result = importUserPackText(JSON.stringify(pack), [])
    expect(result.errors).toEqual([])
    expect(result.imported).toBe(1)
    expect(result.templates[0].name).toBe("Network")
  })

  it("appends JSON templates without replacing existing personal queries", () => {
    const first = importUserPackText(JSON.stringify(pack), [])
    const result = importUserPackText(JSON.stringify(pack), first.templates)
    expect(result.imported).toBe(1)
    expect(result.templates.map(({ id }) => id)).toEqual([
      "network",
      "network-2"
    ])
    expect(result.templates[0]).toBe(first.templates[0])
    expect(result.templates[1].byType?.IP?.field).toBe("RemoteIP")
  })

  it("reports malformed JSON without changing the library", () => {
    const existing = []
    const result = importUserPackText("not-json", existing)
    expect(result.templates).toBe(existing)
    expect(result.imported).toBe(0)
    expect(result.errors[0]).toMatch(/valid JSON/)
  })

  it("imports a plain text file using the selected language", () => {
    const result = importPersonalQueryFile(
      {
        action: "import",
        filename: "Failed sign-ins.txt",
        dialect: "kql",
        text: "SigninLogs | take 10"
      },
      []
    )
    expect(result.templates[0]).toMatchObject({
      name: "Failed sign ins",
      dialect: "kql",
      kind: "standard",
      body: "SigninLogs | take 10"
    })
    expect(
      importPersonalQueryFile(
        {
          action: "import",
          filename: "Events.txt",
          text: "SigninLogs"
        },
        result.templates
      )
    ).toMatchObject({
      templates: result.templates,
      imported: 0,
      errors: [expect.stringContaining("single technology")]
    })
  })

  it("infers a query language from a file extension", () => {
    const result = importPersonalQueryFile(
      {
        action: "import",
        filename: "Connections.spl",
        text: "index=proxy | stats count"
      },
      []
    )
    expect(result.templates[0]).toMatchObject({
      name: "Connections",
      dialect: "spl"
    })
  })

  it("imports supported Markdown blocks and preserves descriptions and warnings", () => {
    const fence = "```"
    const text = [
      "# Personal queries",
      "## Bad",
      fence + "kql",
      "{{unknown}}",
      fence,
      "## Success",
      "Authentication succeeded.",
      fence + "kql",
      "SigninLogs",
      fence,
      "## Proxy",
      fence + "spl",
      "index=proxy",
      fence
    ].join("\n")
    const result = importPersonalQueryFile(
      { action: "import", filename: "queries.md", text },
      []
    )
    expect(result.errors).toEqual([])
    expect(result.warnings[0]).toMatch(/unknown placeholder/)
    expect(
      result.templates.map(({ name, dialect }) => [name, dialect])
    ).toEqual([
      ["Success", "kql"],
      ["Proxy", "spl"]
    ])
    expect(result.templates[0].description).toBe("Authentication succeeded.")
  })
})

describe("manually saved queries", () => {
  it("appends a standard query and saves text, description and parameters", () => {
    const existing = importUserPackText(JSON.stringify(pack), []).templates
    const result = addPersonalQuery(
      {
        name: "Network",
        description: "Look up a user's sign-ins",
        dialect: "kql",
        body: "SigninLogs\n| where UserPrincipalName == <account>"
      },
      existing
    )
    expect(result.imported).toBe(1)
    expect(result.templates[0]).toBe(existing[0])
    expect(result.templates[1]).toMatchObject({
      id: "network-2",
      description: "Look up a user's sign-ins",
      dialect: "kql",
      kind: "standard",
      body: "SigninLogs\n| where UserPrincipalName == {{var:account|quote}}",
      variables: [{ id: "account", label: "account" }]
    })
  })

  it("assigns unique schema-valid ids to duplicate long names", () => {
    const input = { name: "x".repeat(90), dialect: "kql", body: "SigninLogs" }
    const first = addPersonalQuery(input, [])
    const second = addPersonalQuery(input, first.templates)
    expect(second.templates.map(({ id }) => id)).toEqual([
      "x".repeat(64),
      "x".repeat(62) + "-2"
    ])
  })
})

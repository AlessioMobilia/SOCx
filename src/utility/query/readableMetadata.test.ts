import { describe, expect, it } from "vitest"

import { parseReadablePack } from "./readablePacks"
import { bundledDialectMap, renderTemplate } from "./render"
import { importPersonalQueryFile } from "./userImport"

const dialects = bundledDialectMap()
const knownDialects = new Set(dialects.keys())

// "~~~" keeps the fixtures readable inside template literals.
const parse = (text: string, referenceUrl?: string) =>
  parseReadablePack(text, {
    filename: "queries.md",
    referenceUrl,
    id: "fixture",
    knownDialects
  })

const only = (text: string) => {
  const { packs, warnings } = parse(text)
  expect(packs).toHaveLength(1)
  return { pack: packs[0], template: packs[0].templates[0], warnings }
}

const render = (
  text: string,
  variables: Record<string, string> = {},
  position = 0
) => {
  const { pack } = only(text)
  return renderTemplate({
    pack,
    template: pack.templates[position],
    dialects,
    indicators: [],
    variables
  }).queries[0].text
}

const COMPLETE = `---
vendor: Microsoft
author: "Example SOC"
hostnames: security.microsoft.com
unknown-key: ignored
---

# Endpoint hunts

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| \`range\` | Time range | \`24h\` | \`1h\`, \`24h\`, \`7d\` | |
| \`device\` | Device name | | | Leave empty for all |
| \`all\` | Include everything | off | on / off | |

## Execution › Scripting
<!-- group: execution/scripts -->

### Encoded PowerShell
<!-- id: encoded-powershell -->

What it finds.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell, base64
- Reference: https://example.test/research

~~~kql
T | where Timestamp > ago(<range|raw>) | where <all|raw> or Device startswith <device>
~~~
`

describe("metadata of Markdown queries", () => {
  it("reads every detail of a complete document", () => {
    const { pack, template, warnings } = only(COMPLETE)
    expect(warnings).toEqual([])
    expect(pack).toMatchObject({
      name: "Endpoint hunts",
      vendor: "Microsoft",
      author: "Example SOC",
      match: { hostnames: ["security.microsoft.com"] },
      groups: [
        {
          id: "execution",
          label: "Execution",
          children: [{ id: "scripts", label: "Scripting" }]
        }
      ],
      variables: [
        {
          id: "range",
          label: "Time range",
          default: "24h",
          options: ["1h", "24h", "7d"]
        },
        { id: "all", type: "checkbox", default: "false" },
        {
          id: "device",
          label: "Device name",
          description: "Leave empty for all"
        }
      ]
    })
    expect(template).toMatchObject({
      id: "encoded-powershell",
      group: "execution/scripts",
      description: "What it finds.",
      mitre: ["T1059.001", "T1027.010"],
      tags: ["powershell", "base64"],
      reference: "https://example.test/research"
    })
    expect(render(COMPLETE)).toBe(
      'T | where Timestamp > ago(24h) | where false or Device startswith ""'
    )
  })

  it("needs nothing but a labelled code block", () => {
    const { pack, template, warnings } = only("~~~kql\nT | take 1\n~~~")
    expect(warnings).toEqual([])
    expect(template.name).toBe("Query at line 1")
    expect(template.group).toBeUndefined()
    expect(template.tags).toBeUndefined()
    expect(pack.groups).toBeUndefined()
  })

  it("never requires a parameter to be described", () => {
    const text = `## Parameters
| Parameter | Default |
|---|---|
| range | 7d |
| unused | x |

## Q
~~~kql
T | where Time > ago(<range|raw>) and User == <user_name>
~~~`
    const { pack, warnings } = only(text)
    expect(warnings).toEqual([])
    expect(pack.variables?.map(({ id, label }) => [id, label])).toEqual([
      ["range", "range"],
      ["user-name", "user_name"]
    ])
    expect(render(text, { "user-name": "a" })).toBe(
      'T | where Time > ago(7d) and User == "a"'
    )
  })

  it("keeps a trusted mark for the catalogue index only", () => {
    const { pack } = only("---\nverified: true\n---\n# A\n~~~kql\nT\n~~~")
    expect(pack.verified).toBe(false)
  })

  it.each([
    ["- **Tags:** a, `b`, #c, A"],
    ["* **Tags**: a, b, c"],
    ["**Tags:** a; b; c"],
    ["tags: a, b, c"],
    ["- Tag: a, b,\n  c"]
  ])("reads the tags written as %j", (line) => {
    const { template, warnings } = only(
      `# Q\n\nText.\n\n${line}\n\n~~~kql\nT\n~~~`
    )
    expect(warnings).toEqual([])
    expect(template.description).toBe("Text.")
    expect(template.tags).toEqual(["a", "b", "c"])
  })

  it("reads techniques with names and links, and reports the malformed ones", () => {
    const { template, warnings } = only(`# Q
- MITRE ATT&CK: [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell, t1027, T1059.01, T1027
~~~kql
T
~~~`)
    expect(template.mitre).toEqual(["T1059.001", "T1027"])
    expect(warnings).toEqual(['Line 2: "T1059.01" is not an ATT&CK technique'])
  })

  it.each([
    ["https://example.test/a_(b)", "https://example.test/a_(b)"],
    ["[Post](https://example.test/a)", "https://example.test/a"],
    ["<https://example.test/a>", "https://example.test/a"],
    ["see https://example.test/a.", "https://example.test/a"],
    ["javascript:alert(1)", "https://example.test/file.md"],
    ["internal wiki", "https://example.test/file.md"]
  ])("takes a safe link from the reference %j", (value, expected) => {
    const { packs } = parse(
      `# Q\n- Reference: ${value}\n~~~kql\nT\n~~~`,
      "https://example.test/file.md"
    )
    expect(packs[0].templates[0].reference).toBe(expected)
  })

  it("accepts the details after the query and in subsections", () => {
    const { pack, warnings } = only(`# Hunts
## Persistence
### New services
#### Description
Services created today.
#### Query
~~~kql
A
~~~
#### Details
- Tags: service
### Run keys
Autostart entries.
~~~kql
B
~~~
- Tags: registry
`)
    expect(warnings).toEqual([])
    expect(
      pack.templates.map(({ name, description, tags, group }) => [
        name,
        description,
        tags,
        group
      ])
    ).toEqual([
      ["New services", "Services created today.", ["service"], "persistence"],
      ["Run keys", "Autostart entries.", ["registry"], "persistence"]
    ])
  })

  it("shares the details between two languages of the same query", () => {
    const { packs } = parse(`# Hunts
## Failed logons
Counts failures.
- Tags: logon
### KQL
~~~kql
A
~~~
### Splunk
~~~spl
B
~~~`)
    expect(
      packs.map(({ dialect, templates: [{ name, description, tags }] }) => [
        dialect,
        name,
        description,
        tags
      ])
    ).toEqual([
      ["kql", "Failed logons", "Counts failures.", ["logon"]],
      ["spl", "Failed logons", "Counts failures.", ["logon"]]
    ])
  })

  it("does not pass details from one query to the next", () => {
    const { pack } = only(`# H
## A
- Tags: one
~~~kql
A
~~~
## B
~~~kql
B
~~~`)
    expect(pack.templates.map(({ tags }) => tags)).toEqual([["one"], undefined])
  })
})

describe("sections of Markdown queries", () => {
  const groupsOf = (text: string) =>
    only(text).pack.templates.map(({ name, group }) => [name, group])

  it("works without sections and with one, two or more levels", () => {
    expect(groupsOf("# T\n## Q\n~~~kql\nA\n~~~")).toEqual([["Q", undefined]])
    expect(
      groupsOf(`# T
## Direct
~~~kql
A
~~~
## Identity
### Q1
~~~kql
A
~~~
### Cloud
#### Q2
~~~kql
A
~~~
#### Deep
##### Q3
~~~kql
A
~~~
## Network > DNS
### Q4
~~~kql
A
~~~`)
    ).toEqual([
      ["Direct", undefined],
      ["Q1", "identity"],
      ["Q2", "identity/cloud"],
      ["Q3", "identity/cloud"],
      ["Q4", "network/dns"]
    ])
  })

  it("does not turn a query into the group of its variants", () => {
    expect(
      groupsOf("# T\n## Q\n~~~kql\nA\n~~~\n### Variant\n~~~kql\nB\n~~~")
    ).toEqual([
      ["Q", undefined],
      ["Variant", undefined]
    ])
  })

  it("keeps headings without Latin letters apart", () => {
    const groups = groupsOf(
      "# T\n## 実行\n### A\n~~~kql\nA\n~~~\n## 永続化\n### B\n~~~kql\nB\n~~~"
    ).map(([, group]) => group)
    expect(new Set(groups).size).toBe(2)
  })

  it("ignores a group comment that does not fit the heading", () => {
    const { template, warnings } = only(
      "# T\n## One\n<!-- group: a/b/c -->\n### Q\n~~~kql\nA\n~~~"
    )
    expect(template.group).toBe("one")
    expect(warnings).toEqual([
      'Line 3: group "a/b/c" does not match its heading'
    ])
  })
})

describe("identifiers of Markdown queries", () => {
  it("keeps the written id free from generated ones", () => {
    const { pack, warnings } = only(`# T
## Logons
~~~kql
A
~~~
## Other
<!-- id: logons -->
~~~kql
B
~~~
## Third
<!-- id: logons -->
~~~kql
C
~~~
## Fourth
<!-- id: Not Valid -->
~~~kql
D
~~~`)
    expect(pack.templates.map(({ id }) => id)).toEqual([
      "logons-2",
      "logons",
      "third",
      "fourth"
    ])
    expect(warnings).toEqual([
      'Line 12: the id "logons" is already used',
      'Line 17: "Not Valid" is not a valid id'
    ])
  })
})

describe("parameter tables", () => {
  const variable = (row: string, header = "Parameter | Default | Choices") =>
    only(`# Q
| ${header} |
|${"---|".repeat(header.split("|").length)}
| ${row} |

~~~kql
T | where <x|raw>
~~~`).pack.variables?.[0]

  it.each([
    ["`<x\\|raw>` | `a, b` |", { default: "a, b" }],
    ["x | — | |", { default: undefined }],
    ["x | `-` | |", { default: "-" }],
    ["x | `a\\|b` | |", { default: "a|b" }],
    ["X | 5 | any number |", { default: "5", options: undefined }],
    ["x | | 1h, 24h |", { default: "1h", options: ["1h", "24h"] }],
    ["x | 7d | 1h, 24h |", { default: "7d", options: ["7d", "1h", "24h"] }],
    ["x | | `a,b`, `c` |", { options: ["a,b", "c"] }],
    ["x | On | on/off |", { type: "checkbox", default: "true" }],
    ["x | | on / off |", { type: "checkbox", default: "false" }],
    ["x | true | true / false |", { type: "checkbox", default: "true" }],
    ["x", { label: "x" }]
  ])("reads the row %j", (row, expected) => {
    expect(variable(row)).toMatchObject(expected)
  })

  it("accepts a table without outer pipes and unknown columns", () => {
    const { pack, template } = only(`# Q
Text.

Parameter | Unit | Description | Default
--- | :---: | --- | ---
x | hours | How far back | 5

~~~kql
T | take <x|raw>
~~~`)
    expect(template.description).toBe("Text.")
    expect(pack.variables).toEqual([
      expect.objectContaining({
        id: "x",
        label: "x",
        description: "How far back",
        default: "5"
      })
    ])
  })

  it("gives a query its own values without touching the others", () => {
    const text = `# T
## Parameters
| Parameter | Default |
|---|---|
| range | 24h |

## A
~~~kql
A | where t > ago(<range|raw>)
~~~
## B
| Parameter | Default |
|---|---|
| range | 30d |

~~~kql
B | where t > ago(<range|raw>)
~~~
## C
~~~kql
C | where t > ago(<range|raw>)
~~~`
    expect([0, 1, 2].map((position) => render(text, {}, position))).toEqual([
      "A | where t > ago(24h)",
      "B | where t > ago(30d)",
      "C | where t > ago(24h)"
    ])
    expect(only(text).pack.variables?.map(({ id }) => id)).toEqual([
      "range",
      "range-2"
    ])
  })

  it("shares a parameter that has a default and a note", () => {
    const { pack } = only(`# T
## Parameters
| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| index | Index | main | | Narrow it down |
| span | Span | 10m | 1m, 10m | Width of a bar |
| all | Everything | on | on / off | Slow |

## A
~~~spl
index=<index|raw> <all|raw> span=<span|raw>
~~~
## B
~~~spl
index=<index|raw> <all|raw> span=<span|raw>
~~~`)
    expect(pack.variables?.map(({ id }) => id)).toEqual([
      "index",
      "all",
      "span"
    ])
    expect(pack.templates[1].body).toBe(pack.templates[0].body)
  })

  it("keeps the quotes written around a raw parameter", () => {
    const text = `## Q
~~~spl
host="<host|raw>" user="<user>" path='<path|raw>'
~~~`
    expect(render(text, { host: "srv-*", user: "bob", path: "a" })).toBe(
      `host="srv-*" user="bob" path='a'`
    )
  })

  it("finds the shared table at the end of the document", () => {
    expect(
      render(`# T
## A
~~~kql
A | take <n|raw>
~~~
## Parameters
| Parameter | Default |
|---|---|
| n | 5 |`)
    ).toBe("A | take 5")
  })

  it("leaves unrelated tables and comments alone", () => {
    const { packs, warnings } = parse(`# T
| Option | Default |
|---|---|
| x | 5 |

<!--
## Draft
~~~kql
HIDDEN
~~~
-->
## Q
~~~kql
T | take <x|raw>
~~~`)
    expect(warnings).toEqual([])
    expect(packs[0].templates.map(({ name }) => name)).toEqual(["Q"])
    expect(packs[0].variables).toEqual([
      expect.objectContaining({ id: "x", default: undefined })
    ])
  })
})

describe("indicator queries in Markdown", () => {
  const text = `# IOC
## Contacts
- Private addresses: ignored
- Indicators per query: 50

| Indicator | Field | Operator |
|---|---|---|
| ip | \`RemoteIP\` | \`in~\` |
| Domain, URL | \`RemoteUrl\` | \`has_any\` |

~~~kql
T | where {{field}} {{op}} ({{iocs}})
~~~
## Plain
~~~kql
T
~~~`

  it("reads the table that says where each indicator is", () => {
    const { packs, warnings } = parse(text)
    expect(warnings).toEqual([])
    expect(packs.map(({ id, kind }) => [id, kind])).toEqual([
      ["readable-fixture-kql-ioc", "ioc"],
      ["readable-fixture-kql", "standard"]
    ])
    const [pack] = packs
    expect(pack.templates[0]).toMatchObject({
      excludePrivate: true,
      maxItems: 50,
      requiresIocs: true
    })
    expect(
      renderTemplate({
        pack,
        template: pack.templates[0],
        dialects,
        indicators: [{ type: "IP", value: "203.0.113.10" }]
      }).queries[0].text
    ).toContain('RemoteIP in~ ("203.0.113.10")')
  })

  it("explains what is missing", () => {
    const { packs, warnings } = parse(
      "# Q\n~~~kql\nT | where IP in ({{iocs}})\n~~~\n## R\n| Indicator | Field |\n|---|---|\n| Planet | x |\n| IP | y |\n\n~~~kql\nT | where {{field}} in ({{iocs}})\n~~~"
    )
    expect(packs[0].templates.map(({ name }) => name)).toEqual(["R"])
    expect(warnings).toEqual([
      "Line 2: add an Indicator table that names the field of each type",
      'Line 8: unknown indicator type "Planet"'
    ])
  })
})

describe("robustness", () => {
  it("reads Windows line endings and a byte order mark", () => {
    const { pack, template, warnings } = only(
      "\uFEFF" + COMPLETE.replace(/\n/g, "\r\n")
    )
    expect(warnings).toEqual([])
    expect(pack.vendor).toBe("Microsoft")
    expect(template.tags).toEqual(["powershell", "base64"])
  })

  it("does not import the examples shown inside a longer block", () => {
    const { packs, warnings } = parse(
      "# Guide\n````markdown\n## Example\n```kql\nT\n```\n````\n## Real\n```kql\nU\n```"
    )
    expect(warnings).toEqual([])
    expect(packs[0].templates.map(({ name }) => name)).toEqual(["Real"])
  })

  it("follows Markdown when a heading ends with a hash", () => {
    expect(only("## C#\n~~~kql\nT\n~~~").template.name).toBe("C#")
    expect(only("## Closed ##\n~~~kql\nT\n~~~").template.name).toBe("Closed")
  })

  it.each([
    "[",
    "[a](<",
    "**a ",
    "<!-- ",
    "# a    ",
    "- Tags: a, ",
    "- Reference: https://a.test/....",
    "| - ",
    "`a",
    " "
  ])("reads a hostile document made of %j in reasonable time", (piece) => {
    const long = piece.repeat(Math.floor(240_000 / piece.length))
    const started = performance.now()
    const { warnings } = parse(
      `# T\n${long}x\n## Q\n# ${long}x\n${"~".repeat(3)}kql\nT\n~~~`
    )
    expect(warnings).not.toContain("Query file exceeds the size limit")
    expect(performance.now() - started).toBeLessThan(2_000)
  })

  it("treats a leading rule as text when it is not front matter", () => {
    expect(only("---\n\n# T\n## Q\n~~~kql\nT\n~~~").template.name).toBe("Q")
    expect(
      only("---\n\n# T\nIntro.\n\n---\n## Q\n~~~kql\nT\n~~~").pack.name
    ).toBe("T")
  })

  it("removes Markdown emphasis from names and descriptions", () => {
    const { template } = only(
      "# T\n## **Logons** of `svc_*` [x](https://a.test)\nUses `ago` and **care**, 2 * 3 * 4.\n~~~kql\nT\n~~~"
    )
    expect(template.name).toBe("Logons of svc_* x")
    expect(template.description).toBe("Uses ago and care, 2 * 3 * 4.")
  })

  it("keeps the metadata when a file is copied to My queries", () => {
    const { templates, errors } = importPersonalQueryFile(
      { action: "import", filename: "q.md", text: COMPLETE },
      []
    )
    expect(errors).toEqual([])
    expect(templates[0]).toMatchObject({
      id: "encoded-powershell",
      group: "execution/scripts",
      tags: ["powershell", "base64"],
      mitre: ["T1059.001", "T1027.010"],
      reference: "https://example.test/research"
    })
    expect(templates[0].variables?.[0].default).toBe("24h")
  })
})

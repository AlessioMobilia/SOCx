import { describe, expect, it } from "vitest"

import { formatSmartContainer, formatSmartSelection } from "./smartFormatting"

const mount = (html: string): HTMLElement => {
  document.body.innerHTML = html
  return document.body
}

const select = (startId: string, endId = startId): Selection => {
  const start = document.getElementById(startId)!
  const end = document.getElementById(endId)!
  const range = document.createRange()
  range.setStart(start.firstChild!, 0)
  range.setEnd(end.firstChild!, end.firstChild!.textContent!.length)
  const selection = window.getSelection()!
  selection.removeAllRanges()
  selection.addRange(range)
  return selection
}

const selectOffsets = (
  startId: string,
  startOffset: number,
  endId: string,
  endOffset: number
): Selection => {
  const start = document.getElementById(startId)!
  const end = document.getElementById(endId)!
  const startText = document
    .createTreeWalker(start, NodeFilter.SHOW_TEXT)
    .nextNode()!
  const endText = document
    .createTreeWalker(end, NodeFilter.SHOW_TEXT)
    .nextNode()!
  const range = document.createRange()
  range.setStart(startText, startOffset)
  range.setEnd(endText, endOffset)
  const selection = window.getSelection()!
  selection.removeAllRanges()
  selection.addRange(range)
  return selection
}

const table = `
  <table>
    <thead><tr><th>Device</th><th>Process</th><th>Severity</th><th>Status</th></tr></thead>
    <tbody>
      <tr><td id="r1c1">host-1</td><td id="r1c2"><a>powershell.exe</a></td><td id="r1c3">High</td><td id="r1c4">Blocked</td></tr>
      <tr><td id="r2c1">host-2</td><td id="r2c2"></td><td id="r2c3">Medium</td><td id="r2c4">Observed</td></tr>
      <tr><td id="r3c1">host-3</td><td id="r3c2">cmd.exe</td><td id="r3c3">Low</td><td id="r3c4">Allowed</td></tr>
    </tbody>
  </table>
`

describe("smart formatting tables", () => {
  it("formats complete semantic tables and keeps empty cells", () => {
    const result = formatSmartContainer(mount(table))
    expect(result?.kind).toBe("semantic-table")
    expect(result?.text).toContain("| Device | Process | Severity | Status |")
    expect(result?.text).toContain("| host-2 |  | Medium | Observed |")
  })

  it("keeps a two-column relational table tabular", () => {
    const result = formatSmartContainer(
      mount(
        "<table><thead><tr><th>User</th><th>Role</th></tr></thead><tbody><tr><td>Alice</td><td>Admin</td></tr><tr><td>Bob</td><td>Reader</td></tr></tbody></table>"
      )
    )
    expect(result?.kind).toBe("semantic-table")
    expect(result?.text).toContain("| User | Role |")
  })

  it("returns only selected middle columns with their real headers", () => {
    mount(table)
    const result = formatSmartSelection(select("r1c2", "r1c3"))
    expect(result?.text).toBe(
      "| Process | Severity |\n| --- | --- |\n| powershell.exe | High |"
    )
  })

  it("returns a single selected cell as a one-column table", () => {
    mount(table)
    const result = formatSmartSelection(select("r1c3"))
    expect(result?.text).toBe("| Severity |\n| --- |\n| High |")
  })

  it("keeps selected rows and all covered columns aligned", () => {
    mount(table)
    const result = formatSmartSelection(select("r1c1", "r2c4"))
    expect(result?.text).toContain("| Device | Process | Severity | Status |")
    expect(result?.text).toContain(
      "| host-1 | powershell.exe | High | Blocked |"
    )
    expect(result?.text).toContain("| host-2 |  | Medium | Observed |")
    expect(result?.text).not.toContain("host-3")
  })

  it("supports ARIA grids with explicit column indices", () => {
    const result = formatSmartContainer(
      mount(
        `<div role="grid"><div role="row"><span role="columnheader" aria-colindex="1">IOC</span><span role="columnheader" aria-colindex="2">Score</span></div><div role="row"><span role="gridcell" aria-colindex="1">example.test</span><span role="gridcell" aria-colindex="2">90</span></div></div>`
      )
    )
    expect(result?.kind).toBe("semantic-table")
    expect(result?.text).toContain("| IOC | Score |")
    expect(result?.text).toContain("| example.test | 90 |")
  })

  it("finds grid cells nested in presentation wrappers", () => {
    const result = formatSmartContainer(
      mount(
        `<div role="grid"><div role="row"><span role="columnheader">IOC</span><span role="presentation"><span role="columnheader">Score</span></span></div><div role="row"><span role="gridcell">example.test</span><span role="presentation"><span role="gridcell">90</span></span></div></div>`
      )
    )
    expect(result?.kind).toBe("semantic-table")
    expect(result?.text).toContain("| IOC | Score |")
    expect(result?.text).toContain("| example.test | 90 |")
  })

  it("keeps column positions after colspan cells", () => {
    const result = formatSmartContainer(
      mount(
        `<table><tr><th>Summary</th><th>Detail</th><th>Risk</th></tr><tr><td colspan="2">Combined value</td><td>High</td></tr></table>`
      )
    )
    expect(result?.text).toContain("| Combined value |  | High |")
  })

  it("keeps column positions after rowspan cells", () => {
    const result = formatSmartContainer(
      mount(
        `<table><tr><th>Group</th><th>IOC</th><th>Score</th></tr><tr><td rowspan="2">A</td><td>one.test</td><td>90</td></tr><tr><td>two.test</td><td>40</td></tr></table>`
      )
    )
    expect(result?.text).toContain("| A | one.test | 90 |")
    expect(result?.text).toContain("|  | two.test | 40 |")
  })

  it("uses the most specific labels from grouped header rows", () => {
    const html = `<table><thead><tr><th colspan="2">Identity</th><th rowspan="2">Risk</th></tr><tr><th id="host-header">Host</th><th id="user-header">User</th></tr></thead><tbody><tr><td id="grouped-host">pc-01</td><td id="grouped-user">Alice</td><td id="grouped-risk">High</td></tr></tbody></table>`
    const complete = formatSmartContainer(mount(html))
    expect(complete?.text).toContain("| Host | User | Risk |")

    mount(html)
    const partial = formatSmartSelection(select("grouped-user", "grouped-risk"))
    expect(partial?.text).toBe(
      "| User | Risk |\n| --- | --- |\n| Alice | High |"
    )
  })

  it("uses neutral headers for a selected headerless table region", () => {
    mount(`<table><tr><td id="a">one.test</td><td id="b">90</td></tr></table>`)
    const result = formatSmartSelection(select("a", "b"))
    expect(result?.kind).toBe("semantic-table")
    expect(result?.text).toBe(
      "| Column 1 | Column 2 |\n| --- | --- |\n| one.test | 90 |"
    )
  })

  it("expands partial text selections to their table cells", () => {
    mount(table)
    const result = formatSmartSelection(selectOffsets("r1c2", 2, "r1c3", 2))
    expect(result?.text).toBe(
      "| Process | Severity |\n| --- | --- |\n| powershell.exe | High |"
    )
  })

  it("escapes Markdown pipes and backslashes inside cells", () => {
    const result = formatSmartContainer(
      mount(
        `<table><tr><th>Rule</th><th>Path</th></tr><tr><td>A | B</td><td>C:\\Temp</td></tr></table>`
      )
    )
    expect(result?.text).toContain("| A \\| B | C:\\\\Temp |")
  })

  it("does not turn marked property rows into relational tables", () => {
    mount(
      `<table><tr><td><a data-field-name="host">host</a></td><td><a id="property" class="f-v" data-field-name="host">OLF6</a></td></tr></table>`
    )
    const result = formatSmartSelection(select("property"))
    expect(result?.kind).toBe("semantic-key-value")
    expect(result?.text).toBe("host: OLF6")
  })
})

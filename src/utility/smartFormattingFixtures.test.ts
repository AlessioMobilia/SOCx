import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { describe, expect, it } from "vitest"

import { formatSmartContainer, formatSmartSelection } from "./smartFormatting"

const fixtures = readFileSync(
  resolve(process.cwd(), "src/utility/fixtures/smartFormattingPages.html"),
  "utf8"
).split(/^_{10,}\s*$/m)

const mount = (fixture: string): HTMLElement => {
  document.body.innerHTML = fixture
  return document.body
}

const selectElement = (element: Element): Selection => {
  const range = document.createRange()
  range.selectNodeContents(element)
  const selection = window.getSelection()!
  selection.removeAllRanges()
  selection.addRange(range)
  return selection
}

const labelByText = (root: Element, text: string): HTMLLabelElement =>
  Array.from(root.querySelectorAll("label")).find(
    (label) => label.textContent?.trim() === text
  )!

describe("smart formatting supplied HTML fixtures", () => {
  it.each([
    [0, "[role='grid'][aria-colcount]", 0],
    [3, "table", 0],
    [3, "table", 1],
    [3, "table", 2],
    [4, "table", 1]
  ] as const)(
    "keeps fixture %s table %s/%s consistent with rendered geometry",
    (fixtureIndex, selector, index) => {
      const root = mount(fixtures[fixtureIndex])
      const table = root.querySelectorAll<HTMLElement>(selector)[index]
      const expected = formatSmartContainer(table)!
      table
        .querySelectorAll<HTMLElement>(
          "td, th, [role='gridcell'], [role='columnheader'], [role='cell']"
        )
        .forEach((cell, cellIndex) => {
          const left = (cellIndex % 4) * 200
          const top = Math.floor(cellIndex / 4) * 30
          cell.getBoundingClientRect = () =>
            ({
              left,
              top,
              right: left + 180,
              bottom: top + 20,
              width: 180,
              height: 20,
              x: left,
              y: top,
              toJSON: () => ({})
            }) as DOMRect
        })
      const actual = formatSmartSelection(selectElement(table))
      expect(actual?.kind).toBe(expected.kind)
      // Selected tables name anonymous columns rather than inventing a label.
      expect(actual?.text).toBe(
        expected.text.replace(/^\|  \|/, "| Column 1 |")
      )
    }
  )

  it("loads every supplied example block", () => {
    expect(fixtures).toHaveLength(8)
    fixtures.forEach((fixture) => {
      expect(mount(fixture).textContent?.trim()).toBeTruthy()
    })
  })

  it("formats the complete Sentinel virtualized grid as a table", () => {
    const root = mount(fixtures[0])
    const grid = root.querySelector<HTMLElement>(
      "[role='grid'][aria-colcount]"
    )!
    const result = formatSmartSelection(selectElement(grid))

    expect(result?.kind).toBe("semantic-table")
    expect(result?.text).toContain("| SigninLogs_TimeGenerated |")
    expect(result?.text).toContain("| IPAddress |")
    expect(result?.text).toContain("217.138.208.94")
  }, 10_000)

  it("keeps a partial Sentinel property selection key/value formatted", () => {
    const root = mount(fixtures[0])
    const ipAddress = root.querySelector<HTMLElement>(
      "[context-data-property='IPAddress']"
    )!
    const result = formatSmartSelection(selectElement(ipAddress))

    expect(result?.kind).toBe("semantic-key-value")
    expect(result?.text).toBe("IPAddress: 217.138.208.94")
  })

  it("formats both supplied Azure label/value layouts", () => {
    const identity = mount(fixtures[1])
    const identityResult = formatSmartContainer(
      labelByText(identity, "Nome visualizzato").parentElement!
    )
    expect(identityResult?.text).toBe("Nome visualizzato: pipo Di prova")

    const signIn = mount(fixtures[2])
    const requestLabel = labelByText(signIn, "ID richiesta")
    const requestResult = formatSmartContainer(
      requestLabel.closest<HTMLElement>("[data-formelement]")!
    )
    expect(requestResult?.text).toBe(
      "ID richiesta: 4094a527-1a24-4cc5-a11c-b358330bf400"
    )
  })

  it("distinguishes AbuseIPDB property tables from its history table", () => {
    const root = mount(fixtures[3])
    const tables = Array.from(root.querySelectorAll<HTMLElement>("table"))
    expect(formatSmartContainer(tables[0])?.kind).toBe("semantic-key-value")
    expect(formatSmartContainer(tables[1])?.kind).toBe("semantic-key-value")

    const history = formatSmartContainer(tables[2])
    expect(history?.kind).toBe("semantic-table")
    expect(history?.text).toContain(
      "| Response | Mode | Time | User | Status |"
    )
    expect(history?.text).toContain("| Finding(Opens new window) | saved |")
  })

  it("formats the supplied Splunk result table with all real headers", () => {
    const root = mount(fixtures[4])
    const resultTable = root.querySelectorAll<HTMLElement>("table")[1]
    const result = formatSmartContainer(resultTable)

    expect(result?.kind).toBe("semantic-table")
    expect(result?.text).toContain("| _time | host | src_ip | dest_ip |")
    expect(result?.text).toContain("| action | UserAgent | webappname |")
  })

  it("keeps the supplied Splunk report chooser parseable with colspan", () => {
    const root = mount(fixtures[5])
    const reports = root.querySelector<HTMLElement>("table.fields")!
    const result = formatSmartContainer(reports)

    expect(result).not.toBeNull()
    expect(result?.text).toContain("linecount: Top values")
    expect(result?.text).toContain("Avg:")
    expect(result?.text).toContain("Min:")
    expect(result?.text).toContain("Max:")
  })

  it.each([6, 7])(
    "formats complete and partial marked fields in supplied fragment %s",
    (fixtureIndex) => {
      const root = mount(`<table>${fixtures[fixtureIndex]}</table>`)
      const table = root.querySelector<HTMLElement>("table")!
      const complete = formatSmartContainer(table)
      expect(complete).not.toBeNull()
      expect(complete?.text).toContain("host")
      expect(complete?.text).toContain("OLF6")

      const hostValue = root.querySelector<HTMLElement>(
        "[data-field-name='host'].f-v"
      )!
      const partial = formatSmartSelection(selectElement(hostValue))
      expect(partial?.kind).toBe("semantic-key-value")
      expect(partial?.text).toBe("host: OLF6")
    }
  )
})

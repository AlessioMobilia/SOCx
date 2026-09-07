import { afterEach, describe, expect, it } from "vitest"

import {
  captureSmartSelection,
  formatSmartContainer,
  formatSmartInputSelection
} from "./smartFormatting"
import { formatSelectedText } from "./utils"

const mount = (html: string) => {
  document.body.innerHTML = html
  const root = document.querySelector<HTMLElement>("#root")!
  for (const element of [root, ...root.querySelectorAll<HTMLElement>("*")]) {
    element.getBoundingClientRect = () =>
      ({
        left: 10,
        top: 10,
        right: 610,
        bottom: 30,
        width: 600,
        height: 20,
        x: 10,
        y: 10,
        toJSON: () => ({})
      }) as DOMRect
  }
  return root
}

const copy = (root: HTMLElement, range?: Range) => {
  const selected = range ?? document.createRange()
  if (!range) selected.selectNodeContents(root)
  const selection = window.getSelection()!
  selection.removeAllRanges()
  selection.addRange(selected)
  const snapshot = captureSmartSelection(selection)!
  return formatSelectedText(selection, snapshot)
}

afterEach(() => {
  window.getSelection()?.removeAllRanges()
  document.body.replaceChildren()
})

describe("smart formatting preservation matrix", () => {
  it.each(["table", "grid"])(
    "keeps whole rendered %s selections tabular",
    (kind) => {
      const rows = [
        ["Time", "Host", "Action"],
        ["2026-09-08T00:00:00Z", "pc-01", "blocked"],
        ["2026-09-08T00:01:00Z", "pc-02", "allowed"]
      ]
      const html =
        kind === "table"
          ? `<table id="root">${rows.map((row, i) => `<tr>${row.map((value) => `<${i ? "td" : "th"}>${value}</${i ? "td" : "th"}>`).join("")}</tr>`).join("")}</table>`
          : `<div id="root" role="grid">${rows.map((row, i) => `<div role="row">${row.map((value) => `<div role="${i ? "gridcell" : "columnheader"}">${value}</div>`).join("")}</div>`).join("")}</div>`
      const root = mount(html)
      expect(copy(root)).toBe(
        "| Time | Host | Action |\n| --- | --- | --- |\n| 2026-09-08T00:00:00Z | pc-01 | blocked |\n| 2026-09-08T00:01:00Z | pc-02 | allowed |"
      )
    }
  )

  it.each(["pre", "code", "div"])(
    "preserves JSON split across highlighted %s nodes",
    (tag) => {
      const root = mount(
        `<${tag} id="root" style="white-space:pre-wrap"><span>{</span><span>"message"</span><span>:</span><span>"keep</span>   <span>these spaces"</span><span>,</span><span>"ip"</span>:"203.0.113.10"}</${tag}>`
      )
      expect(JSON.parse(copy(root).replace(/^```json\n|\n```$/g, ""))).toEqual({
        message: "keep   these spaces",
        ip: "203.0.113.10"
      })
    }
  )

  it("preserves preformatted line breaks and indentation across highlight nodes", () => {
    const root = mount(
      '<pre id="root"><span>function test() {</span>\n  <span>return</span>   <span>42;</span>\n<span>}</span></pre>'
    )
    expect(copy(root)).toBe("function test() {\n  return   42;\n}")
  })

  it("reads only selected preformatted text without hidden state", () => {
    const root = mount(
      '<pre id="root" data-raw="SECRET"><span>outside {"ip":</span><span>"203.0.113.10"</span><span>,"score":7} outside</span><span hidden>HIDDEN</span></pre>'
    )
    const range = document.createRange()
    range.setStart(root.children[0].firstChild!, 8)
    range.setEnd(root.children[2].firstChild!, 11)
    expect(copy(root, range)).toBe(
      '```json\n{\n  "ip": "203.0.113.10",\n  "score": 7\n}\n```'
    )
  })

  it("keeps empty leading and trailing TSV cells aligned", () => {
    const root = mount(
      '<pre id="root">Host\tUser\tStatus\n\talice\tblocked\nhost-2\tbob\t</pre>'
    )
    expect(copy(root)).toBe(
      "| Host | User | Status |\n| --- | --- | --- |\n|  | alice | blocked |\n| host-2 | bob |  |"
    )
  })

  it("keeps colons inside a tab-separated field value", () => {
    const root = mount('<pre id="root">URL\thttps://example.test/a:b</pre>')
    expect(copy(root)).toBe("URL: https://example.test/a:b")
  })

  it("does not drop unmatched lines from mixed text and logfmt", () => {
    const root = mount(
      '<pre id="root">Investigate this event\nuser=alice action=blocked\nKeep this analyst note</pre>'
    )
    expect(copy(root)).toContain("Investigate this event")
    expect(copy(root)).toContain("Keep this analyst note")
  })

  it("keeps continuation lines in plain key/value text", () => {
    const root = mount(
      '<pre id="root">Command: powershell.exe\n  -NoProfile\n  -EncodedCommand ABC\nHost: pc-01</pre>'
    )
    expect(copy(root)).toContain("-NoProfile")
    expect(copy(root)).toContain("-EncodedCommand ABC")
  })

  it("does not use a logfmt-looking fragment inside a colon field as its schema", () => {
    const root = mount(
      '<pre id="root">Command: tool user=alice action=blocked\nHost: pc-01</pre>'
    )
    expect(copy(root)).toContain("Command:")
    expect(copy(root)).toContain("Host:")
  })

  it("keeps CEF extensions with embedded escaped quotes", () => {
    const root = document.createElement("pre")
    root.textContent = String.raw`CEF:0|Example|EDR|1|42|Alert|8|msg="attempt \"user=admin\" failed" action=blocked`
    expect(formatSmartContainer(root)?.text).toContain(
      String.raw`attempt \"user=admin\" failed`
    )
  })

  it("does not inject spaces into highlighted SIEM field values", () => {
    const root = mount(
      '<table id="root"><tr><td>Process</td><td><span>powershell</span><span>.exe</span></td></tr><tr><td>IP</td><td><span>203.0.</span><span>113.10</span></td></tr></table>'
    )
    expect(copy(root)).toBe("Process: powershell.exe\nIP:      203.0.113.10")
  })

  it("uses the same frozen fallback with and without a supplied snapshot", () => {
    const root = mount(
      '<pre id="root">Command: tool\n  --flag\nAnalyst note</pre>'
    )
    const expected = copy(root)
    expect(formatSelectedText(window.getSelection()!)).toBe(expected)
  })

  it.each(["input", "textarea"])(
    "formats only the selected %s value",
    (tag) => {
      const input = document.createElement(tag) as
        HTMLInputElement | HTMLTextAreaElement
      input.value = 'outside {"ip":"203.0.113.10"} outside'
      input.setSelectionRange(8, input.value.length - 8)
      expect(formatSmartInputSelection(input)).toBe(
        '```json\n{\n  "ip": "203.0.113.10"\n}\n```'
      )
      input.setSelectionRange(0, 0)
      expect(formatSmartInputSelection(input)).toBe("")
    }
  )

  it("does not extract passwords or read an entire unselected input", () => {
    const input = document.createElement("input")
    input.type = "password"
    input.value = "secret"
    input.setSelectionRange(0, 6)
    expect(formatSmartInputSelection(input)).toBe("")
    expect(formatSmartInputSelection(document.createElement("div"))).toBeNull()
  })

  it("uses composed ranges for semantic tables inside Shadow DOM", () => {
    const host = mount('<div id="root">retargeted host text</div>')
    const shadow = host.attachShadow({ mode: "open" })
    shadow.innerHTML =
      "<table><tr><th>Host</th><th>Action</th></tr><tr><td>pc-01</td><td>blocked</td></tr></table>"
    const table = shadow.querySelector("table")!
    const range = document.createRange()
    range.selectNodeContents(table)
    const selection = window.getSelection()!
    Object.defineProperty(selection, "getComposedRanges", {
      configurable: true,
      value: () => [range]
    })
    try {
      expect(copy(host)).toBe(
        "| Host | Action |\n| --- | --- |\n| pc-01 | blocked |"
      )
    } finally {
      delete (selection as unknown as { getComposedRanges?: unknown })
        .getComposedRanges
    }
  })
})

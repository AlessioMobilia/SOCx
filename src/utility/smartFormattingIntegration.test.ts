import { describe, expect, it } from "vitest"

import { captureSmartSelection } from "./smartFormatting"
import { formatSelectedText } from "./utils"

const rect = (left: number, top: number, width: number): DOMRect =>
  ({
    x: left,
    y: top,
    left,
    top,
    right: left + width,
    bottom: top + 18,
    width,
    height: 18,
    toJSON: () => ({})
  }) as DOMRect

const selectRoot = (
  html: string
): { root: HTMLElement; selection: Selection } => {
  document.body.innerHTML = html
  const root = document.getElementById("root")!
  root.querySelectorAll<HTMLElement>("[data-rect]").forEach((element) => {
    const [left, top, width] = element.dataset.rect!.split(",").map(Number)
    element.getBoundingClientRect = () => rect(left, top, width)
  })
  const range = document.createRange()
  range.selectNodeContents(root)
  const selection = window.getSelection()!
  selection.removeAllRanges()
  selection.addRange(range)
  return { root, selection }
}

describe("smart formatting public selection flow", () => {
  it("preserves JSON string whitespace through the visual selection path", () => {
    const { selection } = selectRoot(`
      <div id="root"><pre data-rect="100,100,420">{"message":"keep   these spaces","score":7}</pre></div>
    `)
    const snapshot = captureSmartSelection(selection)!
    expect(snapshot.visual?.geometryAvailable).toBe(true)
    expect(formatSelectedText(selection, snapshot)).toContain(
      '"message": "keep   these spaces"'
    )
  })

  it("copies visual fields without internal raw state", () => {
    const { selection } = selectRoot(`
      <div id="root" data-raw='{"origin":"widget","html":"<div>Help</div>"}'>
        <strong data-rect="100,100,60">Host</strong>
        <span data-rect="240,100,90">pc-01</span>
      </div>
    `)
    const snapshot = captureSmartSelection(selection)!

    expect(formatSelectedText(selection, snapshot)).toBe("Host: pc-01")
  })

  it("keeps every selected value when one field contains multiple items", () => {
    const { selection } = selectRoot(`
      <div id="root">
        <div class="item-673">
          <div class="title-616" data-rect="100,100,120">Indirizzi IP</div>
          <div class="message-617">
            <div data-rect="260,100,160">Privato: 10.2.105.110</div>
            <div data-rect="260,124,180">Pubblico: 81.126.57.238</div>
            <button type="button">Vedi informazioni indirizzo IP</button>
          </div>
        </div>
        <div class="item-673">
          <div class="title-616" data-rect="100,160,120">Indirizzo MAC</div>
          <div class="message-617" data-rect="260,160,160">88-AE-DD-41-F0-AE</div>
        </div>
      </div>
    `)
    const snapshot = captureSmartSelection(selection)!

    expect(snapshot.visual?.geometryAvailable).toBe(true)
    expect(formatSelectedText(selection, snapshot)).toBe(
      [
        "Indirizzi IP:  Privato: 10.2.105.110, Pubblico: 81.126.57.238",
        "Indirizzo MAC: 88-AE-DD-41-F0-AE"
      ].join("\n")
    )
  })

  it("uses the frozen rendered text when no structured interpretation is safe", () => {
    const { root, selection } = selectRoot(`
      <article id="root">
        <strong data-rect="100,100,180">Investigation summary</strong>
        <p data-rect="100,126,420">The user opened a suspicious attachment.</p>
        <div role="tooltip" data-rect="100,150,180">Internal tooltip</div>
      </article>
    `)
    const snapshot = captureSmartSelection(selection)!
    root.textContent = "Page mutated after selection"

    expect(formatSelectedText(selection, snapshot)).toBe(
      "Investigation summary\nThe user opened a suspicious attachment."
    )
  })

  it("recovers partial JSON through the frozen visual selection flow", () => {
    const { selection } = selectRoot(`
      <div id="root"><pre data-rect="100,100,420">"ip": "73.115.85.232",
"geo": {
  "city": "Houston",
  "latitude": 29.76328,</pre></div>
    `)
    const snapshot = captureSmartSelection(selection)!

    expect(snapshot.visual?.geometryAvailable).toBe(true)
    expect(formatSelectedText(selection, snapshot)).toBe(
      [
        "```json",
        "{",
        '  "ip": "73.115.85.232",',
        '  "geo": {',
        '    "city": "Houston",',
        '    "latitude": 29.76328',
        "  }",
        "}",
        "```"
      ].join("\n")
    )
  })
})

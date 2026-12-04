import tippy from "tippy.js"
import { describe, expect, it, vi } from "vitest"

import { createTooltip } from "./tooltipFactory"
import { encodeCSVCell } from "./utils"

vi.mock("tippy.js", () => ({
  default: vi.fn().mockReturnValue({ show: vi.fn() })
}))

describe("encoding untrusted report values", () => {
  it("shows provider text literally while retaining tooltip formatting", async () => {
    await createTooltip(
      "ISP: <strong>Example & Co.</strong>\nRisk score: 85%",
      document.createElement("button"),
      [],
      "IP",
      "Unexpected <value>"
    )
    const config = vi.mocked(tippy).mock.calls[0][1]
    const html = String(config?.content)
    expect(html).toContain("&lt;strong&gt;Example &amp; Co.&lt;/strong&gt;")
    expect(html).toContain("Unexpected &lt;value&gt;")
    expect(html).toContain("<span")
    expect(html).not.toContain("<strong>Example")
  })

  it.each([
    ["=1+1", '"\'=1+1"'],
    ["  +42", '"\'  +42"'],
    ["\t@value", '"\'\t@value"'],
    ["－12", '"\'－12"'],
    ['Example, "Co."', '"Example, ""Co."""'],
    [-42, '"-42"']
  ])(
    "encodes %j as a single spreadsheet text or numeric cell",
    (value, expected) => {
      expect(encodeCSVCell(value)).toBe(expected)
    }
  )
})

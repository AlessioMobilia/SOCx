import React, { act } from "react"
import { createRoot } from "react-dom/client"
import { afterEach, describe, expect, it, vi } from "vitest"

import { writeIntelClipboardText } from "../utility/clipboard"
import { formatUnifiedIntelReport } from "../utility/unifiedIntel"
import UnifiedIntelReport from "./UnifiedIntelReport"

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true })

vi.mock("../utility/clipboard", () => ({
  writeIntelClipboardText: vi.fn().mockResolvedValue(true)
}))

const data = {
  AbuseIPDB: {
    data: {
      ipAddress: "203.0.113.10",
      ipVersion: 4,
      isPublic: true,
      abuseConfidenceScore: 78,
      totalReports: 24,
      numDistinctUsers: 10,
      isp: "x".repeat(300),
      usageType: "Data Center",
      countryCode: "NL",
      domain: "example.test",
      isTor: true
    }
  }
}

const mounted: Array<ReturnType<typeof createRoot>> = []
const render = (initialFieldCount?: number) => {
  const host = document.createElement("div")
  document.body.appendChild(host)
  const root = createRoot(host)
  mounted.push(root)
  act(() =>
    root.render(
      <UnifiedIntelReport data={data} initialFieldCount={initialFieldCount} />
    )
  )
  return host
}

afterEach(() => {
  act(() => mounted.splice(0).forEach((root) => root.unmount()))
  document.body.replaceChildren()
  vi.clearAllMocks()
})

describe("unified intelligence presentation", () => {
  it("shows six facts and keeps full remaining values in a collapsed disclosure", () => {
    const host = render()
    const quickFacts =
      host.querySelector("p")!.parentElement!.parentElement!.nextElementSibling!
    expect(quickFacts.querySelector("p")?.textContent).toBe("Quick facts")
    const pills = quickFacts.querySelector(".flex")!
    expect(pills.children).toHaveLength(6)
    const details = quickFacts.querySelector("details")!
    expect(details.open).toBe(false)
    expect(quickFacts.textContent).toContain("x".repeat(300))
  })

  it("keeps additional facts accessible when the initial count is zero", () => {
    const host = render(0)
    expect(host.querySelector("details summary")?.textContent).toContain(
      "additional facts"
    )
  })

  it("copies the full existing report independently of the quick-fact limit", () => {
    const host = render(1)
    act(() => host.querySelector("button")!.click())
    expect(writeIntelClipboardText).toHaveBeenCalledWith(
      formatUnifiedIntelReport(data),
      { successMessage: "✔️ Raw intelligence copied" }
    )
  })
})

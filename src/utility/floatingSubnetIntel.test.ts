import { describe, expect, it } from "vitest"

import { buildFloatingSubnetIntelPresentation } from "./floatingSubnetIntel"

describe("floating subnet intelligence", () => {
  it("keeps subnet details copyable and separates a provider plan error", () => {
    const message = "Free AbuseIPDB block checks support IPv4 /24 to /32 only."
    const presentation = buildFloatingSubnetIntelPresentation("12.76.8.0/16", {
      AbuseIPDB: { error: message, skipped: true }
    })

    expect(presentation.report).toContain("## 12.76.0.0/16")
    expect(presentation.report).toContain("Subnet mask: 255.255.0.0")
    expect(presentation.report).toContain("Broadcast: 12.76.255.255")
    expect(presentation.report).not.toContain("AbuseIPDB status")
    expect(presentation.report).not.toContain(message)
    expect(presentation.clipboard).toContain("Full range:")
    expect(presentation.clipboard).not.toContain(message)
    expect(presentation.abuseError).toBe(message)
  })

  it("merges successful OSINT below the local subnet report", () => {
    const presentation = buildFloatingSubnetIntelPresentation("8.8.8.0/24", {
      AbuseIPDB: {
        data: {
          networkAddress: "8.8.8.0",
          reportedAddress: [{ ipAddress: "8.8.8.8", numReports: 2 }]
        },
        addressSample: {
          ip: "8.8.8.1",
          fields: [{ label: "ISP", value: "Sample Network" }]
        }
      }
    })

    expect(presentation.report).not.toContain("Unified intelligence report")
    expect(presentation.report).toContain("Reported IPs: 1")
    expect(presentation.report).toMatch(/ISP:\s+Sample Network/)
    expect(presentation.report).not.toContain("8.8.8.8")
    expect(presentation.clipboard).not.toContain("Sample Network")
    expect(presentation.report.match(/Network:/g)).toHaveLength(1)
    expect(presentation.abuseError).toBeNull()
  })
})

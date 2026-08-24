import { describe, expect, it } from "vitest"

import {
  buildUnifiedIntelFacts,
  excludeUnifiedIntelFactLabels,
  formatUnifiedIntelReport
} from "./unifiedIntel"
import { buildUnifiedExportTable } from "./utils"

describe("unified intelligence report", () => {
  it("merges providers into one deduplicated field list", () => {
    const data = {
      AbuseIPDB: {
        data: {
          ipAddress: "8.8.8.8",
          abuseConfidenceScore: 10,
          totalReports: 2,
          countryCode: "US",
          isp: "Example Network"
        }
      },
      Ipapi: {
        ip: "8.8.8.8",
        location: { country_code: "US" },
        company: { name: "Example Network" },
        is_proxy: true
      },
      IPinfo: {
        ip: "8.8.8.8",
        geo: { country_code: "US" },
        as: { name: "Example Network" }
      }
    }

    const facts = buildUnifiedIntelFacts(data)
    expect(facts.filter((fact) => fact.label === "IP")).toHaveLength(1)
    expect(facts).toContainEqual(
      expect.objectContaining({ label: "Proxy", value: "Yes" })
    )
    const report = formatUnifiedIntelReport(data)
    expect(report).not.toContain("Unified intelligence report")
    expect(report).not.toContain("\nIP-API\n")
    expect(report).not.toContain("\nIPinfo\n")
  })

  it("keeps provider failures inline without creating provider sections", () => {
    const report = formatUnifiedIntelReport({
      Ipapi: { error: "Quota exceeded" },
      IPinfo: { error: "Invalid token" }
    })
    expect(report).toContain("IP-API status:")
    expect(report).toContain("IPinfo status:")
  })

  it("can hide duplicate calculator fields from quick facts only", () => {
    const facts = buildUnifiedIntelFacts({
      AbuseIPDB: {
        data: {
          networkAddress: "12.76.8.0",
          netmask: "255.255.255.0",
          numPossibleHosts: 256,
          reportedAddress: [{ ipAddress: "12.76.8.8", numReports: 2 }]
        }
      }
    })
    const quickFacts = excludeUnifiedIntelFactLabels(facts, [
      "network",
      "NETMASK",
      "Possible hosts"
    ])

    expect(quickFacts.map((fact) => fact.label)).not.toContain("Network")
    expect(quickFacts.map((fact) => fact.label)).not.toContain("Netmask")
    expect(quickFacts.map((fact) => fact.label)).toContain("Reported IPs")
    expect(
      formatUnifiedIntelReport({
        AbuseIPDB: {
          data: {
            networkAddress: "12.76.8.0",
            netmask: "255.255.255.0",
            reportedAddress: []
          }
        }
      })
    ).toContain("Network:")
  })

  it("shows ProxyCheck risk flags only when detected", () => {
    const negativeReport = formatUnifiedIntelReport({
      ProxyCheck: {
        proxy: false,
        detections: {
          vpn: false,
          tor: false,
          hosting: false,
          anonymous: false,
          compromised: false
        }
      }
    })
    expect(negativeReport).toBe("")

    const positiveReport = formatUnifiedIntelReport({
      ProxyCheck: {
        proxy: true,
        detections: { vpn: true, tor: false }
      }
    })
    expect(positiveReport).toContain("Proxy: Detected")
    expect(positiveReport).toContain("VPN:   Detected")
    expect(positiveReport).not.toContain("TOR:")
  })

  it("colors ProxyCheck operator and risk score consistently", () => {
    const factsFor = (risk: number) =>
      buildUnifiedIntelFacts({
        ProxyCheck: {
          detections: { risk },
          operator: { name: "Example Operator" }
        }
      })

    expect(factsFor(20).find((fact) => fact.label === "Risk score")?.tone).toBe(
      "success"
    )
    expect(factsFor(50).find((fact) => fact.label === "Risk score")?.tone).toBe(
      "warning"
    )
    expect(factsFor(80).find((fact) => fact.label === "Risk score")?.tone).toBe(
      "danger"
    )
    expect(factsFor(20).find((fact) => fact.label === "Operator")?.tone).toBe(
      "danger"
    )
  })

  it("builds one export table instead of provider-specific tables", () => {
    const table = buildUnifiedExportTable({
      "8.8.8.8": {
        AbuseIPDB: {
          data: { ipAddress: "8.8.8.8", abuseConfidenceScore: 0 }
        },
        Ipapi: { company_name: "Example Network" }
      }
    })

    expect(table[0][0]).toBe("IOC")
    expect(table[0]).toContain("Abuse score")
    expect(table[0]).toContain("Company")
    expect(table).toHaveLength(2)
  })
})

import { describe, expect, it } from "vitest"

import {
  buildUnifiedIntelFacts,
  DEFAULT_INITIAL_INTEL_FACT_COUNT,
  excludeUnifiedIntelFactLabels,
  formatUnifiedIntelFacts,
  formatUnifiedIntelReport,
  splitUnifiedIntelFacts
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
    expect(facts.filter((fact) => fact.label === "Country")).toHaveLength(1)
    expect(facts.find((fact) => fact.label === "Country")?.value).toContain(
      "confirmed by 3 sources"
    )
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

  it("replaces verbose IP report lists with one category summary", () => {
    const report = formatUnifiedIntelReport({
      AbuseIPDB: {
        data: {
          ipAddress: "203.0.113.10",
          abuseConfidenceScore: 92,
          totalReports: 184,
          numDistinctUsers: 37,
          lastReportedAt: "2026-08-24T10:00:00Z",
          reports: [
            {
              comment: "Repeated SSH attempts",
              categories: [18, 22],
              reporterCountryName: "Italy",
              reporterId: 42
            },
            { comment: "Port scanner", categories: [14, 22] }
          ]
        }
      }
    })

    expect(report).toContain("Reports:")
    expect(report).toContain("184")
    expect(report).toContain("Distinct reporters:")
    expect(report).toContain("Last report:")
    expect(report).toContain(
      "Recent categories:  SSH (2), Port scan (1), Brute-force (1)"
    )
    expect(report).not.toContain("Repeated SSH attempts")
    expect(report).not.toContain("Reporter ID")
    expect(report).not.toContain("Why suspicious")
    expect(report.split("\n")[0]).toMatch(/IP:\s+203\.0\.113\.10/)
  })

  it("summarizes provider agreement and makes attribution conflicts explicit", () => {
    const agreement = buildUnifiedIntelFacts({
      VirusTotal: {
        data: {
          id: "203.0.113.10",
          type: "ip_address",
          attributes: {
            country: "NL",
            asn: 64500,
            as_owner: "Example Network",
            last_analysis_stats: { harmless: 2 }
          }
        }
      },
      Ipapi: {
        ip: "203.0.113.10",
        location: { country: "Netherlands", country_code: "NL" },
        asn: { asn: "AS64500", org: "Example Network" }
      },
      IPinfo: {
        ip: "203.0.113.10",
        geo: { country_code: "NL" },
        as: { asn: "AS64500", name: "Example Network" }
      }
    })

    expect(agreement.filter((fact) => fact.label === "Country")).toHaveLength(1)
    expect(agreement.find((fact) => fact.label === "Country")?.value).toMatch(
      /confirmed by 3 sources$/
    )
    expect(agreement.filter((fact) => fact.label === "ASN")).toHaveLength(1)
    expect(agreement.find((fact) => fact.label === "ASN")?.value).toMatch(
      /confirmed by 3 sources$/
    )

    const conflict = buildUnifiedIntelFacts({
      AbuseIPDB: { data: { ipAddress: "203.0.113.10", countryCode: "NL" } },
      Ipapi: {
        ip: "203.0.113.10",
        location: { country_code: "DE" },
        asn: { asn: "AS64500", org: "Example Network" }
      },
      IPinfo: {
        ip: "203.0.113.10",
        geo: { country_code: "NL" },
        as: { asn: "AS64501", name: "Different Transit" }
      }
    })
    const countryConflict = conflict.find(
      (fact) => fact.label === "Country conflict"
    )
    expect(countryConflict?.tone).toBe("warning")
    expect(countryConflict?.value).toBe("AbuseIPDB: NL\nIP-API: DE\nIPinfo: NL")

    const asnConflict = conflict.find((fact) => fact.label === "ASN conflict")
    expect(asnConflict?.value).toBe(
      "IP-API: AS64500, Example Network\nIPinfo: AS64501, Different Transit"
    )
    expect(formatUnifiedIntelFacts([asnConflict!])).toBe(
      [
        "- ASN conflict:",
        "  - IP-API: AS64500, Example Network",
        "  - IPinfo: AS64501, Different Transit"
      ].join("\n")
    )
  })

  it("bounds the initial facts and keeps actionable signals ahead of detail", () => {
    const facts = buildUnifiedIntelFacts({
      AbuseIPDB: {
        data: {
          ipAddress: "203.0.113.10",
          ipVersion: 4,
          isPublic: true,
          abuseConfidenceScore: 78,
          totalReports: 24,
          numDistinctUsers: 10,
          lastReportedAt: "2026-08-24T10:00:00Z",
          isp: "Example Network",
          usageType: "Data Center",
          countryCode: "NL",
          domain: "example.test",
          hostnames: ["one.test", "two.test", "three.test", "four.test"],
          isTor: true,
          reports: Array.from({ length: 10 }, (_, index) => ({
            comment: `Verbose report ${index + 1}`,
            categories: [index + 1]
          }))
        }
      },
      Ipapi: {
        ip: "203.0.113.10",
        location: { country_code: "NL", city: "Amsterdam" },
        is_proxy: true
      }
    })
    const groups = splitUnifiedIntelFacts(
      facts,
      DEFAULT_INITIAL_INTEL_FACT_COUNT
    )

    expect(groups.initial).toHaveLength(DEFAULT_INITIAL_INTEL_FACT_COUNT)
    expect(groups.additional.length).toBeGreaterThan(0)
    expect(groups.initial[0].label).toBe("Abuse score")
    expect(groups.initial.map((fact) => fact.label)).toEqual(
      expect.arrayContaining(["Abuse score", "Reports", "TOR", "Proxy"])
    )
    expect(facts.some((fact) => fact.label === "Why suspicious")).toBe(false)
    expect(
      facts.filter((fact) => fact.label === "Recent categories")
    ).toHaveLength(1)
    expect(
      facts.find((fact) => fact.label === "Recent categories")?.value
    ).toMatch(/\(\+7 more\)$/)
    expect(formatUnifiedIntelFacts(facts)).not.toContain("Verbose report")
  })

  it.each([NaN, Infinity, -Infinity, 0, -1, 2.8])(
    "keeps all facts available with initial count %s without changing the report",
    (count) => {
      const facts = Array.from({ length: 10 }, (_, index) => ({
        label: `Field ${index}`,
        value: "x".repeat(300),
        tone: "neutral" as const
      }))
      const report = formatUnifiedIntelFacts(facts)
      const groups = splitUnifiedIntelFacts(facts, count)
      expect([...groups.initial, ...groups.additional]).toEqual(facts)
      expect(groups.initial).toHaveLength(
        Number.isFinite(count) ? Math.max(0, Math.floor(count)) : 6
      )
      expect(formatUnifiedIntelFacts(facts)).toBe(report)
    }
  )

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
    expect(positiveReport).toMatch(/Proxy:\s+Detected/)
    expect(positiveReport).toMatch(/VPN:\s+Detected/)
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

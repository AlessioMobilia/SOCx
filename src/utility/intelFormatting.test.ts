import { describe, expect, it } from "vitest"

import {
  buildAbuseIntel,
  buildNvdIntel,
  buildVirusTotalIntel,
  classifyIntelTextLine,
  formatIntelSummary
} from "./intelFormatting"
import {
  ABUSE_FIELDS,
  buildExportTables,
  getAbuseExportFields,
  getNvdExportFields,
  getVirusTotalExportFields,
  NVD_FIELDS,
  VT_FIELDS
} from "./utils"

describe("compact intelligence formatting", () => {
  it("caps file aliases and reports a valid digital signature", () => {
    const summary = buildVirusTotalIntel({
      data: {
        id: "a".repeat(64),
        type: "file",
        attributes: {
          meaningful_name: "invoice_update.exe",
          names: [
            "invoice_update.exe",
            "invoice.exe",
            "update.exe",
            "viewer.scr",
            "sample.bin"
          ],
          type_description: "Win32 EXE",
          size: 844_000,
          md5: "c".repeat(32),
          sha1: "b".repeat(40),
          sha256: "a".repeat(64),
          last_analysis_stats: {
            malicious: 34,
            suspicious: 2,
            harmless: 10,
            undetected: 26
          },
          signature_info: {
            verified: "Signed",
            signers: "Example Software S.p.A.",
            product: "Example Viewer"
          },
          last_analysis_results: {
            Microsoft: {
              category: "malicious",
              result: "Trojan:Win32/FakeDoc"
            },
            ESET: { category: "malicious", result: "Win32/TrojanDownloader" },
            Sophos: { category: "suspicious", result: "Mal/Generic-S" },
            Extra: { category: "malicious", result: "Generic" }
          }
        }
      }
    })

    const text = formatIntelSummary(summary!)
    expect(text).toMatch(
      /Other names:\s+invoice\.exe, update\.exe, viewer\.scr \(\+1\)/
    )
    expect(text).toMatch(/Signature:\s+Signed — valid/)
    expect(text).toMatch(/Signature signer:\s+Example Software S\.p\.A\./)
    expect(text).toMatch(/Detection \(Microsoft\):\s+Trojan:Win32\/FakeDoc/)
    expect(text).toContain("Additional detections: +1")
    expect(text).not.toMatch(/^- IOC:/m)
    expect(text).toMatch(/^- MD5:\s+c{32}$/m)
    expect(text).toMatch(/^- SHA1:\s+b{40}$/m)
    expect(text).toMatch(/^- SHA256:\s+a{64}$/m)
    expect(text.split("a".repeat(64))).toHaveLength(2)
    expect(
      summary?.sections.find((section) => section.title === "Digital signature")
        ?.fields[0].tone
    ).toBe("success")
  })

  it("marks an invalid signature as warning rather than asserting malware", () => {
    const summary = buildVirusTotalIntel({
      data: {
        id: "b".repeat(64),
        type: "file",
        attributes: {
          last_analysis_stats: {},
          signature_info: {
            verified: "Signed",
            "signers details": [
              { name: "Example Ltd", status: "Certificate expired" }
            ]
          }
        }
      }
    })
    const status = summary?.sections.find(
      (section) => section.title === "Digital signature"
    )?.fields[0]
    expect(status?.value).toContain("Signed — invalid")
    expect(status?.tone).toBe("warning")
  })

  it("extracts a compact WHOIS summary", () => {
    const summary = buildVirusTotalIntel({
      data: {
        id: "example.test",
        type: "domain",
        attributes: {
          last_analysis_stats: {
            malicious: 0,
            suspicious: 0,
            harmless: 12,
            undetected: 30
          },
          whois: [
            "Registrar: Example Registrar LLC",
            "Creation Date: 2024-11-07T00:00:00Z",
            "Registry Expiry Date: 2026-11-07T00:00:00Z",
            "Registrant Organization: Example Hosting Ltd",
            "Registrant Country: NL"
          ].join("\n"),
          last_https_certificate: {
            subject: { CN: "example.test" },
            issuer: { CN: "Example CA" },
            validity: {
              not_before: "2026-01-01T00:00:00Z",
              not_after: "2026-04-01T00:00:00Z"
            }
          }
        }
      }
    })
    const text = formatIntelSummary(summary!)
    expect(text).not.toContain("\nOverview\n")
    expect(text).not.toContain("\nWHOIS\n")
    expect(text).toMatch(/Registrar:\s+Example Registrar LLC/)
    expect(text).toMatch(/Organization:\s+Example Hosting Ltd/)
    expect(text).toMatch(/Country:\s+NL/)
    expect(text).toMatch(/Certificate Subject:\s+example\.test/)
    expect(text).toMatch(/Certificate Issuer:\s+Example CA/)
  })

  it("compacts AbuseIPDB report history and preserves its useful signals", () => {
    const summary = buildAbuseIntel({
      data: {
        ipAddress: "203.0.113.10",
        abuseConfidenceScore: 92,
        totalReports: 184,
        numDistinctUsers: 37,
        ipVersion: 4,
        isPublic: true,
        isp: "Example Hosting",
        usageType: "Data Center/Web Hosting/Transit",
        countryCode: "NL",
        countryName: "Netherlands",
        hostnames: ["one.test", "two.test", "three.test", "four.test"],
        isTor: true,
        isWhitelisted: true,
        reports: [
          {
            reportedAt: "2026-08-24T10:00:00Z",
            comment: "Repeated SSH attempts",
            categories: [18, 22],
            reporterCountryName: "Italy",
            reporterId: 42
          },
          {
            reportedAt: "2026-08-23T09:00:00Z",
            comment: "More scanner detail that should not clutter the output",
            categories: [14, 18, 22],
            reporterCountryCode: "DE",
            reporterId: 84
          },
          {
            reportedAt: "2026-08-22T08:00:00Z",
            comment: "Duplicate category values in one report",
            categories: [22, 22, 99]
          }
        ]
      }
    })
    const text = formatIntelSummary(summary!)
    expect(text).not.toContain("\nNetwork\n")
    expect(text).not.toContain("\nSignals\n")
    expect(text).toMatch(
      /Hostnames:\s+one\.test, two\.test, three\.test \(\+1\)/
    )
    expect(text).toMatch(/Country:\s+Netherlands \(NL\)/)
    expect(text).toMatch(/IP version:\s+4/)
    expect(text).toMatch(
      /Recent categories:\s+SSH \(3\), Brute-force \(2\), Port scan \(1\) \(\+1 more\)/
    )
    expect(text).not.toContain("Repeated SSH attempts")
    expect(text).not.toContain("Recent report 1")
    expect(text).not.toContain("Reporter ID")
    expect(
      summary?.sections[0].fields.find((field) => field.label === "Abuse score")
        ?.tone
    ).toBe("danger")
    expect(
      summary?.sections[2].fields.find((field) => field.label === "TOR")?.tone
    ).toBe("warning")
    expect(
      summary?.sections[2].fields.find((field) => field.label === "Whitelisted")
        ?.tone
    ).toBe("success")
  })

  it("does not color undetected counts or unsigned files as benign", () => {
    expect(classifyIntelTextLine("- Undetected: 70")).toBe("neutral")
    expect(classifyIntelTextLine("- Status: Unsigned")).toBe("neutral")
    expect(
      classifyIntelTextLine(
        "- Verdict: 0 malicious · 0 suspicious · 10 harmless"
      )
    ).toBe("success")
  })

  it("classifies ProxyCheck operator and risk score lines", () => {
    expect(classifyIntelTextLine("- Operator: Example Operator")).toBe("danger")
    expect(classifyIntelTextLine("- Risk score: 33")).toBe("success")
    expect(classifyIntelTextLine("- Risk score: 34")).toBe("warning")
    expect(classifyIntelTextLine("- Risk score: 66")).toBe("warning")
    expect(classifyIntelTextLine("- Risk score: 67")).toBe("danger")
  })

  it("keeps spreadsheet export schemas aligned with enriched values", () => {
    expect(getAbuseExportFields({})).toHaveLength(ABUSE_FIELDS.length)
    expect(getVirusTotalExportFields({}, {})).toHaveLength(VT_FIELDS.length)
    expect(getNvdExportFields({})).toHaveLength(NVD_FIELDS.length)
  })

  it("keeps export rows aligned without repeating source indicators", () => {
    const hash = "a".repeat(64)
    const tables = buildExportTables({
      [hash]: {
        VirusTotal: {
          data: {
            id: hash,
            type: "file",
            attributes: {
              md5: "c".repeat(32),
              sha1: "b".repeat(40),
              sha256: hash
            }
          }
        }
      },
      "203.0.113.10": {
        AbuseIPDB: { data: { ipAddress: "203.0.113.10" } }
      },
      "CVE-2021-44228": {
        NVD: { vulnerabilities: [{ cve: { id: "CVE-2021-44228" } }] }
      }
    })

    expect(tables.virusTotal[0]).toEqual(VT_FIELDS)
    expect(tables.abuseIPDB[0]).toEqual(ABUSE_FIELDS)
    expect(tables.nvd[0]).toEqual(NVD_FIELDS)
    Object.values(tables).forEach(([headers, row]) => {
      expect(row).toHaveLength(headers.length)
    })
    expect(tables.virusTotal[1].filter((value) => value === hash)).toHaveLength(
      1
    )
    expect(
      tables.abuseIPDB[1].filter((value) => value === "203.0.113.10")
    ).toHaveLength(1)
    expect(
      tables.nvd[1].filter((value) => value === "CVE-2021-44228")
    ).toHaveLength(1)
  })

  it("prefers a specific identity field over an equivalent generic IOC", () => {
    const text = formatIntelSummary({
      title: "Example",
      sections: [
        {
          title: "Overview",
          fields: [
            { label: "IOC", value: "hxxps://example[.]test/path" },
            { label: "URL", value: "https://example.test/path" },
            { label: "URL", value: "https://example.test/path" }
          ]
        },
        {
          title: "WHOIS",
          fields: [{ label: "Country", value: "NL" }]
        },
        {
          title: "Network",
          fields: [{ label: "Country", value: "NL" }]
        }
      ]
    })

    expect(text).not.toContain("IOC:")
    expect(text.match(/^- URL:/gm)).toHaveLength(1)
    expect(text).toMatch(/^- Country:\s+NL$/m)
    expect(text).toMatch(/^- Network Country:\s+NL$/m)
  })

  it("formats NVD CVE details using CVSS, CWE, affected products and KEV data", () => {
    const summary = buildNvdIntel({
      vulnerabilities: [
        {
          cve: {
            id: "CVE-2021-44228",
            vulnStatus: "Analyzed",
            published: "2021-12-10T10:15:09.143",
            lastModified: "2026-08-11T19:33:44.513",
            descriptions: [
              { lang: "en", value: "Remote code execution in Apache Log4j." }
            ],
            metrics: {
              cvssMetricV31: [
                {
                  type: "Primary",
                  cvssData: {
                    version: "3.1",
                    baseScore: 10,
                    baseSeverity: "CRITICAL",
                    vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
                  },
                  exploitabilityScore: 3.9,
                  impactScore: 6
                }
              ]
            },
            weaknesses: [
              {
                description: [
                  { lang: "en", value: "CWE-20" },
                  { lang: "en", value: "CWE-502" }
                ]
              }
            ],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                        versionStartIncluding: "2.0-beta9",
                        versionEndExcluding: "2.16.0"
                      }
                    ]
                  }
                ]
              }
            ],
            cisaExploitAdd: "2021-12-10",
            cisaActionDue: "2021-12-24",
            cisaVulnerabilityName: "Apache Log4j2 Remote Code Execution",
            cisaRequiredAction: "Apply updates.",
            references: [{ url: "https://logging.apache.org/security.html" }]
          }
        }
      ]
    })

    const text = formatIntelSummary(summary!)
    expect(text).toMatch(/CVE:\s+CVE-2021-44228/)
    expect(text).toMatch(/CVSS:\s+v3\.1 · 10\.0 · CRITICAL/)
    expect(text).toContain("CWE-20, CWE-502")
    expect(text).toContain("apache log4j (>= 2.0-beta9; < 2.16.0)")
    expect(text).toContain("CISA KEV:")
    expect(text).toContain("Remote code execution in Apache Log4j")
  })
})

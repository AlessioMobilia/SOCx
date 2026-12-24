import { describe, expect, it } from "vitest"

import { servicesConfig } from "./servicesConfig"

describe("IOC service catalog", () => {
  it("exposes the new public providers for their supported IOC types", () => {
    expect(servicesConfig.availableServices.IP).toEqual(
      expect.arrayContaining([
        "CiscoTalos",
        "URLhaus",
        "Spamhaus",
        "RIPEstat",
        "ThreatMiner"
      ])
    )
    expect(servicesConfig.availableServices.Domain).toEqual(
      expect.arrayContaining(["CloudflareRadar", "CTSearch"])
    )
    expect(servicesConfig.availableServices.Hash).toContain("CIRCLHashlookup")
    expect(servicesConfig.availableServices.CVE).toEqual(["NVD", "Google"])
    expect(servicesConfig.availableServices.Subnet).toEqual([
      "AbuseIPDB",
      "RIPEstat",
      "Google"
    ])
  })

  it("only offers services that support the indicator type", () => {
    const samples: Record<string, string> = {
      Subnet: "8.8.8.0/24",
      IP: "8.8.8.8",
      Domain: "example.com",
      URL: "https://example.com/a",
      Hash: "a".repeat(64),
      Email: "user@example.com",
      ASN: "AS13335",
      MAC: "00:11:22:33:44:55",
      CVE: "CVE-2021-44228"
    }
    for (const [type, names] of Object.entries(
      servicesConfig.availableServices
    )) {
      for (const name of names) {
        const service = servicesConfig.services[name]
        expect(service.supportedTypes, `${name}/${type}`).toContain(type)
        expect(service.url(type, samples[type]), `${name}/${type}`).toMatch(
          /^https:\/\//
        )
      }
    }
  })

  it("uses the URL-safe VirusTotal identifier, also for Unicode URLs", () => {
    const { url } = servicesConfig.services.VirusTotal
    expect(url("URL", "http://ev.test/login?x=~~~")).toBe(
      "https://www.virustotal.com/gui/url/aHR0cDovL2V2LnRlc3QvbG9naW4_eD1-fn4"
    )
    expect(url("URL", "http://ev.test/\u4f60")).toMatch(/\/url\/[\w-]+$/)
  })

  it("builds encoded direct lookup URLs", () => {
    expect(
      servicesConfig.services.CiscoTalos.url(
        "URL",
        "https://example.com/path?a=1"
      )
    ).toContain("search=https%3A%2F%2Fexample.com%2Fpath%3Fa%3D1")
    expect(servicesConfig.services.RIPEstat.url("ASN", "AS13335")).toBe(
      "https://stat.ripe.net/resource/AS13335"
    )
    expect(
      servicesConfig.services.CIRCLHashlookup.url("Hash", "a".repeat(40))
    ).toContain("/lookup/sha1/")
    expect(servicesConfig.services.NVD.url("CVE", "cve-2021-44228")).toBe(
      "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    )
    expect(servicesConfig.services.AbuseIPDB.url("Subnet", "8.8.8.0/24")).toBe(
      "https://www.abuseipdb.com/check-block/8.8.8.0/24"
    )
  })
})

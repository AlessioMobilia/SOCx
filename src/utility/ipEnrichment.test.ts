import { describe, expect, it } from "vitest"

import {
  formatIpEnrichment,
  getIpapiFacts,
  getIpinfoFacts,
  resolveAutomaticIpapiPreference,
  resolveIpapiPreference,
  resolveIpinfoPreference,
  resolveKeyedIpapiPreference
} from "./ipEnrichment"
import { parseAndFormatResults } from "./utils"

describe("IP enrichment providers", () => {
  it("enables anonymous IP-API by default and requires a key for IPinfo", () => {
    expect(resolveIpapiPreference(undefined)).toBe(true)
    expect(resolveIpapiPreference(false)).toBe(false)
    expect(resolveIpinfoPreference(true, false)).toBe(false)
    expect(resolveIpinfoPreference(true, true)).toBe(true)
  })

  it("enables automatic IP-API checks by default only when a key exists", () => {
    expect(resolveAutomaticIpapiPreference(undefined, false)).toBe(false)
    expect(resolveAutomaticIpapiPreference(undefined, true)).toBe(true)
    expect(resolveAutomaticIpapiPreference(true, false)).toBe(true)
    expect(resolveAutomaticIpapiPreference(false, true)).toBe(false)
  })

  it("never starts key-gated IP-API enrichment without a key", () => {
    expect(resolveKeyedIpapiPreference(true, false)).toBe(false)
    expect(resolveKeyedIpapiPreference(undefined, true)).toBe(true)
    expect(resolveKeyedIpapiPreference(false, true)).toBe(false)
  })

  it("normalizes complete IP-API responses and identifies risk signals", () => {
    const facts = getIpapiFacts({
      ip: "8.8.8.8",
      rir: "ARIN",
      is_proxy: true,
      is_vpn: false,
      company: { name: "Example Network", domain: "example.net" },
      asn: { asn: 64500, org: "Example ASN", route: "8.8.8.0/24" },
      location: { country: "United States", country_code: "US" }
    })

    expect(facts).toContainEqual({
      label: "Proxy",
      value: "Yes",
      signal: true
    })
    expect(facts).not.toContainEqual(expect.objectContaining({ label: "VPN" }))
    expect(formatIpEnrichment("IP-API", { ip: "8.8.8.8" })).toContain(
      "IP: 8.8.8.8"
    )
  })

  it("normalizes IPinfo Core and Plus response fields", () => {
    const facts = getIpinfoFacts({
      ip: "1.1.1.1",
      geo: { country: "Australia", country_code: "AU", city: "Sydney" },
      as: { asn: "AS13335", name: "Cloudflare", type: "hosting" },
      is_hosting: true,
      anonymous: { is_tor: true, is_vpn: false }
    })

    expect(facts).toContainEqual({
      label: "Hosting",
      value: "Yes",
      signal: true
    })
    expect(facts).toContainEqual({
      label: "TOR",
      value: "Yes",
      signal: true
    })
    expect(formatIpEnrichment("IPinfo", { ip: "1.1.1.1" })).toContain("IPinfo")
  })

  it("omits negative risk flags but keeps descriptive booleans", () => {
    const ipapiFacts = getIpapiFacts({
      is_bogon: false,
      is_datacenter: false,
      is_tor: false,
      is_proxy: false,
      is_vpn: false,
      is_abuser: false,
      is_mobile: false
    })
    expect(ipapiFacts.map((fact) => fact.label)).toEqual(["Mobile"])
    expect(ipapiFacts[0].value).toBe("No")

    const ipinfoFacts = getIpinfoFacts({
      is_anonymous: false,
      is_hosting: false,
      anonymous: { is_proxy: false, is_tor: false, is_vpn: false }
    })
    expect(ipinfoFacts).toEqual([])
  })

  it("normalizes the flat IPinfo Lite schema", () => {
    const facts = getIpinfoFacts({
      ip: "8.8.8.8",
      asn: "AS15169",
      as_name: "Google LLC",
      as_domain: "google.com",
      country: "United States",
      country_code: "US",
      continent: "North America",
      continent_code: "NA"
    })

    expect(facts).toContainEqual({
      label: "ASN",
      value: "AS15169, Google LLC"
    })
    expect(facts).toContainEqual({
      label: "ASN domain",
      value: "google.com"
    })
  })

  it("includes both providers in combined Bulk and floating reports", () => {
    const report = parseAndFormatResults({
      Ipapi: { ip: "8.8.8.8", company_name: "Example Network" },
      IPinfo: {
        ip: "8.8.8.8",
        asn: "AS15169",
        as_name: "Google LLC"
      }
    })

    expect(report).not.toContain("Unified intelligence report")
    expect(report).toContain("Company: Example Network")
    expect(report).toMatch(/ASN:\s+AS15169, Google LLC/)
    expect(report).not.toContain("\nIP-API\n")
    expect(report).not.toContain("\nIPinfo\n")
  })
})

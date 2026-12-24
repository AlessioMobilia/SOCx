import { describe, expect, it } from "vitest"

import { extractCVEs, extractIOCs, identifyIOC } from "./utils"

describe("CVE IOC detection", () => {
  it("recognizes CVE identifiers case-insensitively", () => {
    expect(identifyIOC("CVE-2021-44228")).toBe("CVE")
    expect(identifyIOC("cve-2024-12345")).toBe("CVE")
    expect(identifyIOC("CVE-24-1234")).toBeNull()
  })

  it("extracts and canonicalizes CVEs in mixed IOC text", () => {
    expect(extractIOCs("Review cve-2021-44228 and 8.8.8.8")).toEqual([
      "CVE-2021-44228",
      "8.8.8.8"
    ])
    expect(extractCVEs("cve-2021-44228, CVE-2024-12345")).toEqual([
      "CVE-2021-44228",
      "CVE-2024-12345"
    ])
  })
})

describe("indicator boundaries", () => {
  it("recognises 32-bit AS numbers", () => {
    expect(identifyIOC("AS396982")).toBe("ASN")
    expect(extractIOCs("origin AS4200000001, AS1.10")).toEqual([
      "AS4200000001",
      "AS1.10"
    ])
  })

  it("does not read C++ scopes as IPv6 addresses", () => {
    expect(extractIOCs("std::vector foo::bar std::add ::")).toBeNull()
  })

  it("still extracts IPv6 addresses next to punctuation", () => {
    expect(
      extractIOCs(
        "SourceIp:2001:db8::1, [2001:db8::2]:443 dst=2001:db8:0:0:0:0:0:3. ::1"
      )
    ).toEqual(["2001:db8::1", "2001:db8::2", "2001:db8:0:0:0:0:0:3", "::1"])
    expect(extractIOCs("from 2001:db8::/32 today")).toEqual(["2001:db8::/32"])
    expect(extractIOCs("::ffff:192.0.2.1")).toEqual(["::ffff:192.0.2.1"])
  })

  it("treats every non-routable address as private", () => {
    for (const ip of [
      "10.0.0.1",
      "127.0.0.1",
      "169.254.1.1",
      "100.64.0.1",
      "::1",
      "fe80::1",
      "fd12:3456::1"
    ]) {
      expect(identifyIOC(ip), ip).toBe("Private IP")
    }
    for (const ip of ["100.63.0.1", "100.128.0.1", "2001:4860:4860::8888"]) {
      expect(identifyIOC(ip), ip).toBe("IP")
    }
  })
})

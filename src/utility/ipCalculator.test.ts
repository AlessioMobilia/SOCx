import { describe, expect, it } from "vitest"

import {
  calculateIPNetwork,
  extractNetworkTargets,
  filterStandaloneIpMembers,
  formatIPNetworkInfo,
  formatNetworkTargetList
} from "./ipCalculator"
import {
  extractIOCs,
  filterAbuseReportedAddresses,
  formatSubnetAbuseData,
  identifyIOC
} from "./utils"

describe("IP and subnet calculator", () => {
  it("does not treat a CIDR base address as a standalone input IP", () => {
    expect(filterStandaloneIpMembers(["192.0.2.0"], new Set<string>())).toEqual(
      []
    )
    expect(
      filterStandaloneIpMembers(
        ["192.0.2.0", "192.0.2.8"],
        new Set(["192.0.2.8"])
      )
    ).toEqual(["192.0.2.8"])
  })

  it("calculates a conventional IPv4 subnet without signed integer errors", () => {
    const info = calculateIPNetwork("192.168.1.130", 26)

    expect(info).toMatchObject({
      inputAddress: "192.168.1.130",
      cidr: "192.168.1.128/26",
      networkAddress: "192.168.1.128",
      broadcastAddress: "192.168.1.191",
      subnetMask: "255.255.255.192",
      wildcardMask: "0.0.0.63",
      firstUsableAddress: "192.168.1.129",
      lastUsableAddress: "192.168.1.190",
      hostIdentifier: "0.0.0.2",
      ipClass: "Class C (legacy)",
      scope: "Private (RFC 1918)",
      isPublic: false
    })
    expect(info?.totalAddresses).toBe(64n)
    expect(info?.usableAddresses).toBe(62n)
  })

  it("treats IPv4 /31 and /32 as usable point-to-point and host routes", () => {
    const pointToPoint = calculateIPNetwork("203.0.114.11", 31)
    const hostRoute = calculateIPNetwork("203.0.114.11", 32)

    expect(pointToPoint).toMatchObject({
      cidr: "203.0.114.10/31",
      firstUsableAddress: "203.0.114.10",
      lastUsableAddress: "203.0.114.11",
      usableAddresses: 2n
    })
    expect(hostRoute).toMatchObject({
      cidr: "203.0.114.11/32",
      firstUsableAddress: "203.0.114.11",
      lastUsableAddress: "203.0.114.11",
      usableAddresses: 1n
    })
  })

  it("calculates and compresses the full IPv6 range", () => {
    const info = calculateIPNetwork("2001:db8::abcd", 64)

    expect(info).toMatchObject({
      cidr: "2001:db8::/64",
      networkAddress: "2001:db8::",
      broadcastAddress: null,
      firstAddress: "2001:db8::",
      lastAddress: "2001:db8::ffff:ffff:ffff:ffff",
      subnetMask: "ffff:ffff:ffff:ffff:0000:0000:0000:0000",
      scope: "Documentation",
      isPublic: false
    })
    expect(info?.totalAddresses).toBe(18446744073709551616n)
    expect(info?.usableAddresses).toBe(info?.totalAddresses)
  })

  it("distinguishes public, private and special-use address space", () => {
    expect(calculateIPNetwork("8.8.8.8", 24)?.scope).toBe(
      "Global unicast (public)"
    )
    expect(calculateIPNetwork("100.64.0.1", 10)?.scope).toBe(
      "Shared address space / CGNAT"
    )
    expect(calculateIPNetwork("fe80::1", 64)?.scope).toBe("Link-local")
    expect(calculateIPNetwork("2606:4700:4700::1111", 64)?.isPublic).toBe(true)
    expect(calculateIPNetwork("127.0.0.1", 8)?.ipClass).toBe(
      "Class A (loopback reserved)"
    )
  })

  it("keeps explicit CIDRs and applies defaults only to standalone IPs", () => {
    expect(
      extractNetworkTargets("8.8.8.8/28, 1.1.1.1 and 2001:db8::1", 24, 64)
    ).toEqual([
      { address: "8.8.8.8", prefix: 28, explicitPrefix: true },
      { address: "1.1.1.1", prefix: 24, explicitPrefix: false },
      { address: "2001:db8::1", prefix: 64, explicitPrefix: false }
    ])
  })

  it("formats a complete copyable subnet report", () => {
    const info = calculateIPNetwork("8.8.8.8", 24)!
    const report = formatIPNetworkInfo(info, ["8.8.8.8"])

    expect(report).toContain("Network: 8.8.8.0")
    expect(report).toContain("Broadcast: 8.8.8.255")
    expect(report).toContain("Usable hosts: 254")
    expect(report).not.toContain("Input IP:")
    expect(report).not.toContain("Input members")
  })

  it("includes member IPs only when a detailed subnet report has several", () => {
    const info = calculateIPNetwork("8.8.8.8", 24)!
    const report = formatIPNetworkInfo(info, ["8.8.8.8", "8.8.8.9"])

    expect(report).toContain("Input members (2): 8.8.8.8, 8.8.8.9")
  })

  it("groups every compact input IP list under its subnet", () => {
    expect(
      formatNetworkTargetList([
        {
          subnet: "8.8.8.0/24",
          inputAddresses: ["8.8.8.8", "8.8.8.8", "8.8.8.9"]
        },
        {
          subnet: "2001:db8::/64",
          inputAddresses: ["2001:db8::1"]
        },
        {
          subnet: "8.8.8.0/24",
          inputAddresses: ["8.8.8.10"]
        }
      ])
    ).toBe(
      "Subnet: 8.8.8.0/24\nIPs:\n- 8.8.8.8\n- 8.8.8.9\n- 8.8.8.10\n\nSubnet: 2001:db8::/64\nIPs:\n- 2001:db8::1"
    )
  })

  it("formats all documented AbuseIPDB check-block details", () => {
    const report = formatSubnetAbuseData({
      data: {
        networkAddress: "8.8.8.0",
        netmask: "255.255.255.0",
        minAddress: "8.8.8.1",
        maxAddress: "8.8.8.254",
        numPossibleHosts: 254,
        addressSpaceDesc: "Public",
        reportedAddress: [
          {
            ipAddress: "8.8.8.8",
            numReports: 3,
            abuseConfidenceScore: 12,
            mostRecentReport: "2026-08-24T10:00:00Z",
            countryCode: "US"
          }
        ]
      }
    })

    expect(report).toContain("Netmask: 255.255.255.0")
    expect(report).toContain("Possible hosts: 254")
    expect(report).toContain("Address space: Public")
    expect(report).toContain("Abuse score: 12%")
    expect(report).toContain("Country: US")
    expect(
      filterAbuseReportedAddresses(
        [
          { abuseConfidenceScore: 12, numReports: 3 },
          { abuseConfidenceScore: 80, numReports: 1 }
        ],
        50
      )
    ).toHaveLength(1)
  })
})

describe("subnet IOC recognition", () => {
  it("recognizes and normalizes IPv4 and IPv6 CIDRs as complete IOCs", () => {
    expect(identifyIOC("8.8.8.8/24")).toBe("Subnet")
    expect(identifyIOC("2001:db8::1/64")).toBe("Subnet")
    expect(extractIOCs("Blocks: 8.8.8.8/24 and 2001:db8::1/64")).toEqual([
      "8.8.8.0/24",
      "2001:db8::/64"
    ])
  })

  it("rejects invalid subnet prefixes", () => {
    expect(identifyIOC("8.8.8.8/33")).toBeNull()
    expect(identifyIOC("2001:db8::1/129")).toBeNull()
  })
})

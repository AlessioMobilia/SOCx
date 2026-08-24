import { describe, expect, it } from "vitest"

import { calculateIPNetwork } from "./ipCalculator"
import { buildSubnetIntelligenceExportTable } from "./subnetIntelligenceExport"

describe("IP and subnet intelligence exports", () => {
  it("builds one complete row per subnet with aggregated intelligence", () => {
    const info = calculateIPNetwork("8.8.8.8", 24)!
    const ipv6Info = calculateIPNetwork("2001:db8::1", 64)!
    const table = buildSubnetIntelligenceExportTable([
      {
        info,
        members: ["8.8.8.8", "8.8.8.9"],
        subnetStatus: "1 reported IP",
        subnetIntel: {
          AbuseIPDB: {
            data: {
              networkAddress: "8.8.8.0/24",
              reportedAddress: [{ ipAddress: "8.8.8.8", numReports: 2 }]
            }
          }
        },
        inputIpIntel: [
          {
            ip: "8.8.8.8",
            data: { Ipapi: { company_name: "Example Network" } }
          },
          {
            ip: "8.8.8.9",
            data: { Ipapi: { company_name: "Second Network" } }
          }
        ]
      },
      {
        info: ipv6Info,
        members: ["2001:db8::1"],
        subnetStatus: "Not checked",
        inputIpIntel: []
      }
    ])

    const headers = table[0]
    const row = table[1]
    expect(table).toHaveLength(3)
    expect(row[headers.indexOf("Subnet")]).toBe("8.8.8.0/24")
    expect(row[headers.indexOf("Input addresses")]).toBe("8.8.8.8, 8.8.8.9")
    expect(row[headers.indexOf("Total addresses")]).toBe("256")
    expect(headers).toContain("Subnet intel · Reported IPs")
    expect(row[headers.indexOf("Input IP intel · Company")]).toBe(
      "8.8.8.8: Example Network | 8.8.8.9: Second Network"
    )
    expect(table[2][headers.indexOf("Total addresses")]).toBe(
      "18446744073709551616"
    )
  })
})

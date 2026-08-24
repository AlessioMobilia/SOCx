import * as XLSX from "xlsx-js-style"

import type { IPNetworkInfo } from "./ipCalculator"
import { buildUnifiedIntelFacts } from "./unifiedIntel"

export type SubnetIntelligenceExportEntry = {
  info: IPNetworkInfo
  members: string[]
  subnetStatus: string
  subnetIntel?: any
  inputIpIntel: Array<{ ip: string; data: any }>
}

export type SubnetIntelligenceExportTable = (string | number)[][]

const FIXED_HEADERS = [
  "Subnet",
  "Input addresses",
  "IP version",
  "Scope",
  "Public",
  "Class",
  "Prefix",
  "Host bits",
  "Host identifier",
  "Network address",
  "Subnet mask",
  "Wildcard mask",
  "Broadcast",
  "First address",
  "Last address",
  "First usable address",
  "Last usable address",
  "Total addresses",
  "Usable addresses",
  "Hex address",
  "Expanded IPv6",
  "Binary address",
  "Binary mask",
  "Subnet verdict"
] as const

const fixedValues = (entry: SubnetIntelligenceExportEntry): string[] => {
  const { info } = entry
  return [
    info.cidr,
    Array.from(new Set(entry.members)).join(", "),
    `IPv${info.version}`,
    info.scope,
    info.isPublic ? "Yes" : "No",
    info.ipClass,
    `/${info.prefix}`,
    String(info.hostBits),
    info.hostIdentifier,
    info.networkAddress,
    info.subnetMask,
    info.wildcardMask ?? "",
    info.broadcastAddress ?? "",
    info.firstAddress,
    info.lastAddress,
    info.firstUsableAddress,
    info.lastUsableAddress,
    info.totalAddresses.toString(),
    info.usableAddresses.toString(),
    info.hexadecimalAddress,
    info.expandedAddress ?? "",
    info.binaryAddress ?? "",
    info.binaryMask ?? "",
    entry.subnetStatus
  ]
}

const aggregateInputIpFacts = (
  entries: SubnetIntelligenceExportEntry["inputIpIntel"]
): Map<string, string> => {
  const values = new Map<string, string[]>()
  for (const entry of entries) {
    for (const fact of buildUnifiedIntelFacts(entry.data)) {
      const current = values.get(fact.label) ?? []
      const value = `${entry.ip}: ${fact.value}`
      if (!current.includes(value)) current.push(value)
      values.set(fact.label, current)
    }
  }
  return new Map(
    Array.from(values, ([label, factValues]) => [label, factValues.join(" | ")])
  )
}

/** Builds one provider-agnostic row per subnet for CSV and Excel. */
export const buildSubnetIntelligenceExportTable = (
  entries: SubnetIntelligenceExportEntry[]
): SubnetIntelligenceExportTable => {
  const prepared = entries.map((entry) => ({
    entry,
    subnetFacts: new Map(
      buildUnifiedIntelFacts(entry.subnetIntel).map((fact) => [
        fact.label,
        fact.value
      ])
    ),
    inputIpFacts: aggregateInputIpFacts(entry.inputIpIntel)
  }))
  const subnetLabels = Array.from(
    new Set(prepared.flatMap((row) => Array.from(row.subnetFacts.keys())))
  )
  const inputIpLabels = Array.from(
    new Set(prepared.flatMap((row) => Array.from(row.inputIpFacts.keys())))
  )

  return [
    [
      ...FIXED_HEADERS,
      ...subnetLabels.map((label) => `Subnet intel · ${label}`),
      ...inputIpLabels.map((label) => `Input IP intel · ${label}`)
    ],
    ...prepared.map(({ entry, subnetFacts, inputIpFacts }) => [
      ...fixedValues(entry),
      ...subnetLabels.map((label) => subnetFacts.get(label) ?? ""),
      ...inputIpLabels.map((label) => inputIpFacts.get(label) ?? "")
    ])
  ]
}

export const exportSubnetIntelligenceToExcel = (
  entries: SubnetIntelligenceExportEntry[]
): void => {
  if (entries.length === 0) return
  const table = buildSubnetIntelligenceExportTable(entries)
  const worksheet = XLSX.utils.aoa_to_sheet(table)
  worksheet["!autofilter"] = { ref: worksheet["!ref"] ?? "A1:A1" }
  worksheet["!cols"] = table[0].map((_, columnIndex) => ({
    wch: Math.min(
      48,
      Math.max(12, ...table.map((row) => String(row[columnIndex] ?? "").length))
    )
  }))
  const workbook = XLSX.utils.book_new()
  XLSX.utils.book_append_sheet(workbook, worksheet, "IP & Subnet")
  XLSX.writeFile(
    workbook,
    `SOCx_IP_Subnet_Intelligence_${new Date().toISOString().split("T")[0]}.xlsx`
  )
}

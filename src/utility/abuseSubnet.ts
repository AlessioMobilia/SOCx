import type { IntelField } from "./intelFormatting"

export type AbuseSubnetData = {
  networkAddress?: string
  netmask?: string
  minAddress?: string
  maxAddress?: string
  numPossibleHosts?: number | string
  addressSpaceDesc?: string
  reportCounts: number[]
}

export type AbuseSubnetResult = {
  data?: AbuseSubnetData
  error?: string
  skipped?: boolean
  addressSample?: { ip: string; fields: IntelField[] }
}

const scoreOf = (entry: any): number => {
  const score = Number(entry?.abuseConfidenceScore)
  return Number.isFinite(score)
    ? Math.min(100, Math.max(0, Math.floor(score)))
    : 0
}

const hasReports = (entry: any): boolean =>
  Number(entry?.numReports ?? entry?.totalReports) > 0

export const summarizeAbuseSubnet = (
  payload: any
): { data: AbuseSubnetData } => {
  const data = payload?.data
  if (!Array.isArray(data?.reportedAddress)) {
    throw new Error("AbuseIPDB returned an invalid subnet response.")
  }
  const reportCounts = Array<number>(101).fill(0)
  for (const entry of data.reportedAddress) {
    const score = scoreOf(entry)
    if (score > 0 || hasReports(entry)) reportCounts[score] += 1
  }
  for (let score = 99; score >= 0; score -= 1) {
    reportCounts[score] += reportCounts[score + 1]
  }
  const {
    networkAddress,
    netmask,
    minAddress,
    maxAddress,
    numPossibleHosts,
    addressSpaceDesc
  } = data
  return {
    data: {
      networkAddress,
      netmask,
      minAddress,
      maxAddress,
      numPossibleHosts,
      addressSpaceDesc,
      reportCounts
    }
  }
}

export const getSubnetReportedCount = (
  data: any,
  confidenceMinimum = 0
): number | undefined => {
  const threshold = Math.min(100, Math.max(0, Math.ceil(confidenceMinimum)))
  if (Array.isArray(data?.reportCounts)) return data.reportCounts[threshold]
  // Bulk Check can restore saved results from before block responses were summarized.
  if (Array.isArray(data?.reportedAddress)) {
    return data.reportedAddress.filter((entry: any) => {
      const score = scoreOf(entry)
      return threshold > 0 ? score >= threshold : score > 0 || hasReports(entry)
    }).length
  }
  return undefined
}

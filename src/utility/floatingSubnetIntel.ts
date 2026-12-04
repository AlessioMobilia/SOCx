import { calculateIPNetwork, formatIPNetworkInfo } from "./ipCalculator"
import {
  buildSubnetAttributionFacts,
  buildUnifiedIntelFacts,
  excludeUnifiedIntelFactLabels,
  formatUnifiedIntelFacts
} from "./unifiedIntel"

const SUBNET_CALCULATOR_FACTS = [
  "Network",
  "Netmask",
  "Minimum address",
  "Maximum address",
  "Possible hosts",
  "Address space"
] as const

export type FloatingSubnetIntelPresentation = {
  report: string
  clipboard: string
  abuseError: string | null
}

const readAbuseError = (data: any): string | null => {
  const value = data?.AbuseIPDB?.error
  if (value === null || value === undefined) return null
  const message = String(value).replace(/\s+/g, " ").trim()
  return message || null
}

const withoutAbuseError = (data: any): any => {
  if (!data || typeof data !== "object" || !data.AbuseIPDB?.error) return data
  const { error: _error, ...abusePayload } = data.AbuseIPDB
  return {
    ...data,
    AbuseIPDB: Object.keys(abusePayload).length > 0 ? abusePayload : undefined
  }
}

/** Keeps local subnet details usable even when an OSINT provider cannot run. */
export const buildFloatingSubnetIntelPresentation = (
  ioc: string,
  data: any
): FloatingSubnetIntelPresentation => {
  const [address, rawPrefix] = ioc.trim().split("/")
  const info = calculateIPNetwork(address ?? "", Number(rawPrefix))
  const networkReport = info
    ? formatIPNetworkInfo(info, [info.inputAddress])
    : ""
  const intelReport = formatUnifiedIntelFacts(
    excludeUnifiedIntelFactLabels(
      buildUnifiedIntelFacts(withoutAbuseError(data)),
      SUBNET_CALCULATOR_FACTS
    )
  )
  const clipboard = [networkReport, intelReport].filter(Boolean).join("\n\n")
  const attribution = formatUnifiedIntelFacts(
    buildSubnetAttributionFacts(data?.AbuseIPDB)
  )

  return {
    report: [clipboard, attribution].filter(Boolean).join("\n\n"),
    clipboard: clipboard ? `${clipboard}\n---\n\n` : "",
    abuseError: readAbuseError(data)
  }
}

import { dedupeIntelFields } from "./intelFieldDeduplication"
import {
  buildAbuseIntel,
  buildNvdIntel,
  buildVirusTotalIntel,
  flattenIntelSummary,
  toneForRiskScore,
  type IntelTone
} from "./intelFormatting"
import { getIpapiFacts, getIpinfoFacts } from "./ipEnrichment"

export type UnifiedIntelFact = {
  label: string
  value: string
  tone: IntelTone
  source?: string
}

const clean = (value: unknown): string =>
  value === null || value === undefined
    ? ""
    : String(value).replace(/\s+/g, " ").trim()

const toneForSignal = (signal: boolean | undefined): IntelTone =>
  signal ? "warning" : "neutral"

const providerError = (source: string, payload: any): UnifiedIntelFact[] =>
  payload?.error
    ? [
        {
          label: `${source} status`,
          value: clean(payload.error),
          tone: "danger"
        }
      ]
    : []

const summaryFacts = (source: string, summary: any): UnifiedIntelFact[] =>
  summary
    ? flattenIntelSummary(summary).map((field) => ({
        label: field.label,
        value: field.value,
        tone: field.tone ?? "neutral",
        source
      }))
    : []

const proxyFacts = (payload: any): UnifiedIntelFact[] => {
  if (!payload || typeof payload !== "object") return []
  const entryKey = Object.keys(payload).find(
    (key) =>
      (key.includes(".") || key.includes(":")) &&
      payload[key] &&
      typeof payload[key] === "object"
  )
  const data = entryKey ? payload[entryKey] : payload
  const detections = data?.detections ?? {}
  const values: Array<[string, unknown, boolean, IntelTone?]> = [
    ["Proxy", data?.proxy ?? detections.proxy, true],
    ["VPN", detections.vpn, true],
    ["TOR", detections.tor, true],
    ["Hosting", detections.hosting, true],
    ["Anonymous", detections.anonymous, true],
    ["Compromised", detections.compromised, true],
    [
      "Risk score",
      detections.risk ?? data?.risk,
      false,
      toneForRiskScore(detections.risk ?? data?.risk)
    ],
    ["Connection type", data?.type, false],
    ["Operator", data?.operator?.name, false, "danger"]
  ]
  return values.flatMap(([label, value, isSignal, explicitTone]) => {
    if (value === null || value === undefined || value === "") return []
    const affirmative =
      value === true ||
      value === 1 ||
      /^(?:true|yes|detected|1)$/i.test(clean(value))
    if (isSignal && !affirmative) return []
    return [
      {
        label,
        value:
          typeof value === "boolean"
            ? value
              ? "Detected"
              : "Not detected"
            : clean(value),
        tone: explicitTone ?? (isSignal ? "warning" : "neutral"),
        source: "ProxyCheck"
      } satisfies UnifiedIntelFact
    ]
  })
}

const subnetFacts = (payload: any): UnifiedIntelFact[] => {
  const data = payload?.data
  if (!data || !Array.isArray(data.reportedAddress)) return []
  const base: UnifiedIntelFact[] = [
    ["Network", data.networkAddress],
    ["Netmask", data.netmask],
    ["Minimum address", data.minAddress],
    ["Maximum address", data.maxAddress],
    ["Possible hosts", data.numPossibleHosts],
    ["Address space", data.addressSpaceDesc],
    ["Reported IPs", data.reportedAddress.length]
  ].flatMap(([label, value]) =>
    value === null || value === undefined || value === ""
      ? []
      : [
          {
            label: String(label),
            value: clean(value),
            tone:
              label === "Reported IPs" && Number(value) > 0
                ? "warning"
                : "neutral",
            source: "AbuseIPDB"
          } satisfies UnifiedIntelFact
        ]
  )
  const reported: UnifiedIntelFact[] = data.reportedAddress.map(
    (entry: any, index: number) => ({
      label: `Reported IP ${index + 1}`,
      value: [
        clean(entry?.ipAddress),
        entry?.abuseConfidenceScore !== undefined
          ? `${clean(entry.abuseConfidenceScore)}% score`
          : "",
        entry?.numReports !== undefined || entry?.totalReports !== undefined
          ? `${clean(entry.numReports ?? entry.totalReports)} reports`
          : "",
        entry?.mostRecentReport ? `Last: ${clean(entry.mostRecentReport)}` : "",
        clean(entry?.countryCode),
        clean(entry?.isp),
        clean(entry?.usageType),
        clean(entry?.domain)
      ]
        .filter(Boolean)
        .join(" · "),
      tone: "warning",
      source: "AbuseIPDB"
    })
  )
  return [...base, ...reported]
}

const disambiguateLabels = (facts: UnifiedIntelFact[]): UnifiedIntelFact[] => {
  const groups = new Map<string, UnifiedIntelFact[]>()
  for (const fact of facts) {
    const key = fact.label.toLowerCase()
    groups.set(key, [...(groups.get(key) ?? []), fact])
  }
  const occurrences = new Map<string, number>()
  return facts.map((fact) => {
    const key = fact.label.toLowerCase()
    const peers = groups.get(key) ?? []
    if (peers.length <= 1) return fact
    const sources = new Set(peers.map((peer) => peer.source ?? ""))
    if (sources.size > 1 && fact.source) {
      return { ...fact, label: `${fact.label} (${fact.source})` }
    }
    const occurrence = (occurrences.get(key) ?? 0) + 1
    occurrences.set(key, occurrence)
    return { ...fact, label: `${fact.label} ${occurrence}` }
  })
}

/** One deduplicated report assembled from every provider response. */
export const buildUnifiedIntelFacts = (data: any): UnifiedIntelFact[] => {
  if (!data || typeof data !== "object") return []
  const abuse = data.AbuseIPDB
  const rawFacts: UnifiedIntelFact[] = [
    ...providerError("AbuseIPDB", abuse),
    ...subnetFacts(abuse),
    ...summaryFacts("AbuseIPDB", buildAbuseIntel(abuse)),
    ...summaryFacts("AbuseIPDB", buildAbuseIntel(data.AbuseIPDBRepresentative)),
    ...providerError("VirusTotal", data.VirusTotal),
    ...summaryFacts("VirusTotal", buildVirusTotalIntel(data.VirusTotal)),
    ...providerError("NVD", data.NVD),
    ...summaryFacts("NVD", buildNvdIntel(data.NVD)),
    ...providerError("IP-API", data.Ipapi),
    ...getIpapiFacts(data.Ipapi).map((fact) => ({
      label: fact.label,
      value: fact.value,
      tone: toneForSignal(fact.signal),
      source: "IP-API"
    })),
    ...providerError("IPinfo", data.IPinfo),
    ...getIpinfoFacts(data.IPinfo).map((fact) => ({
      label: fact.label,
      value: fact.value,
      tone: toneForSignal(fact.signal),
      source: "IPinfo"
    })),
    ...providerError("ProxyCheck", data.ProxyCheck),
    ...proxyFacts(data.ProxyCheck)
  ].filter((fact) => fact.value)

  const deduped = dedupeIntelFields(
    rawFacts.map((fact) => ({ ...fact, section: undefined }))
  ).map(({ section: _section, ...fact }) => fact)
  return disambiguateLabels(deduped)
}

export const excludeUnifiedIntelFactLabels = (
  facts: UnifiedIntelFact[],
  excludedLabels: readonly string[]
): UnifiedIntelFact[] => {
  const excluded = new Set(
    excludedLabels.map((label) => label.trim().toLowerCase())
  )
  return facts.filter((fact) => !excluded.has(fact.label.trim().toLowerCase()))
}

export const formatUnifiedIntelFacts = (facts: UnifiedIntelFact[]): string => {
  if (facts.length === 0) return ""
  const labels = facts.map((fact) => `${fact.label}:`)
  const width = Math.max(...labels.map((label) => label.length))
  return facts
    .map((fact, index) => `- ${labels[index].padEnd(width, " ")} ${fact.value}`)
    .join("\n")
}

export const formatUnifiedIntelReport = (data: any): string =>
  formatUnifiedIntelFacts(buildUnifiedIntelFacts(data))

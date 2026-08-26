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

export const DEFAULT_INITIAL_INTEL_FACT_COUNT = 8

export type UnifiedIntelFactGroups = {
  initial: UnifiedIntelFact[]
  additional: UnifiedIntelFact[]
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

const toneRank: Record<IntelTone, number> = {
  neutral: 0,
  success: 1,
  warning: 2,
  danger: 3
}

const strongestTone = (facts: UnifiedIntelFact[]): IntelTone =>
  facts.reduce<IntelTone>(
    (strongest, fact) =>
      toneRank[fact.tone] > toneRank[strongest] ? fact.tone : strongest,
    "neutral"
  )

const consensusKey = (label: string, value: string): string => {
  if (label === "Country") {
    const code = clean(value).match(/(?:^|[,(\s])([A-Z]{2})\)?$/)?.[1]
    return code ? code.toLowerCase() : clean(value).toLowerCase()
  }
  if (label === "ASN") {
    const number =
      clean(value).match(/\bAS\s*(\d+)\b/i)?.[1] ??
      clean(value).match(/^\s*(\d+)\b/)?.[1]
    return number ? `as${number}` : clean(value).toLowerCase()
  }
  return clean(value).toLowerCase()
}

const CONSENSUS_LABELS = new Set(["Country", "ASN"])

/** Consolidates matching attribution and exposes disagreement instead of hiding it. */
const consolidateProviderConsensus = (
  facts: UnifiedIntelFact[]
): UnifiedIntelFact[] => {
  const indexesByLabel = new Map<string, number[]>()
  facts.forEach((fact, index) => {
    if (!CONSENSUS_LABELS.has(fact.label) || !fact.source) return
    indexesByLabel.set(fact.label, [
      ...(indexesByLabel.get(fact.label) ?? []),
      index
    ])
  })

  const replacements = new Map<number, UnifiedIntelFact>()
  const consumed = new Set<number>()
  for (const [label, indexes] of indexesByLabel) {
    const candidates = indexes.map((index) => facts[index])
    const sources = new Set(candidates.map((fact) => fact.source))
    if (sources.size < 2) continue

    const values = new Map<string, UnifiedIntelFact[]>()
    for (const fact of candidates) {
      const key = consensusKey(label, fact.value)
      values.set(key, [...(values.get(key) ?? []), fact])
    }

    const firstIndex = indexes[0]
    indexes.forEach((index) => consumed.add(index))
    if (values.size === 1) {
      const displayValue = [...candidates].sort(
        (first, second) => second.value.length - first.value.length
      )[0].value
      replacements.set(firstIndex, {
        label,
        value: `${displayValue} · confirmed by ${sources.size} sources`,
        tone: strongestTone(candidates)
      })
      continue
    }

    const allDisagreements = candidates
      .filter(
        (fact, index, all) =>
          all.findIndex(
            (candidate) =>
              candidate.source === fact.source &&
              consensusKey(label, candidate.value) ===
                consensusKey(label, fact.value)
          ) === index
      )
      .map((fact) => `${fact.source}: ${fact.value}`)
    const disagreements = allDisagreements.slice(0, 4)
    const hidden = allDisagreements.length - disagreements.length
    replacements.set(firstIndex, {
      label: `${label} conflict`,
      value: `${disagreements.join(" · ")}${hidden > 0 ? ` (+${hidden} more)` : ""}`,
      tone: "warning"
    })
  }

  return facts.flatMap((fact, index) => {
    const replacement = replacements.get(index)
    if (replacement) return [replacement]
    return consumed.has(index) ? [] : [fact]
  })
}

const RISK_SIGNAL_LABELS = new Set([
  "Anonymous",
  "Bogon",
  "Compromised",
  "Crawler",
  "Datacenter",
  "Hosting",
  "Known abuser",
  "Privacy service",
  "Proxy",
  "Relay",
  "TOR",
  "VPN",
  "VPN service"
])

const buildSuspicionSummary = (
  facts: UnifiedIntelFact[]
): UnifiedIntelFact | null => {
  const reasons: string[] = []
  let highRisk = false
  const markHighRisk = () => {
    highRisk = true
  }
  const factFor = (label: string) => facts.find((fact) => fact.label === label)

  const abuseScore = Number.parseFloat(factFor("Abuse score")?.value ?? "0")
  const reportCount = Number.parseInt(factFor("Reports")?.value ?? "0", 10)
  if (abuseScore > 0 || reportCount > 0) {
    reasons.push(
      `AbuseIPDB ${abuseScore}%${reportCount > 0 ? ` with ${reportCount} reports` : ""}`
    )
    if (abuseScore >= 60) markHighRisk()
  }

  const reportedIpCount = Number.parseInt(
    factFor("Reported IPs")?.value ?? "0",
    10
  )
  if (reportedIpCount > 0) {
    reasons.push(
      `AbuseIPDB ${reportedIpCount} reported IP${reportedIpCount === 1 ? "" : "s"}`
    )
  }

  const verdict = factFor("Verdict")?.value ?? ""
  const malicious = Number(verdict.match(/(\d+)\s+malicious/i)?.[1] ?? 0)
  const suspicious = Number(verdict.match(/(\d+)\s+suspicious/i)?.[1] ?? 0)
  if (malicious > 0 || suspicious > 0) {
    reasons.push(
      `VirusTotal ${[
        malicious > 0 ? `${malicious} malicious` : "",
        suspicious > 0 ? `${suspicious} suspicious` : ""
      ]
        .filter(Boolean)
        .join(", ")}`
    )
    if (malicious > 0) markHighRisk()
  }

  const kev = factFor("CISA KEV")
  const cvss = factFor("CVSS")
  if (kev) {
    reasons.push("listed in CISA KEV")
    markHighRisk()
  } else if (cvss && (cvss.tone === "danger" || cvss.tone === "warning")) {
    reasons.push(`CVSS ${cvss.value}`)
    if (cvss.tone === "danger") markHighRisk()
  }

  const proxyRisk = factFor("Risk score")
  if (
    proxyRisk &&
    (proxyRisk.tone === "warning" || proxyRisk.tone === "danger")
  ) {
    reasons.push(`proxy risk score ${proxyRisk.value}`)
    if (proxyRisk.tone === "danger") markHighRisk()
  }

  const detectedSignals = Array.from(
    new Set(
      facts
        .filter(
          (fact) =>
            RISK_SIGNAL_LABELS.has(fact.label) &&
            (fact.tone === "warning" || fact.tone === "danger")
        )
        .map((fact) => fact.label)
    )
  )
  if (detectedSignals.length > 0) {
    const visible = detectedSignals.slice(0, 3)
    reasons.push(
      `signals: ${visible.join(", ")}${detectedSignals.length > visible.length ? ` (+${detectedSignals.length - visible.length})` : ""}`
    )
  }

  const categories = factFor("Recent categories")?.value
  if (categories) reasons.push(`activity: ${categories}`)

  if (reasons.length === 0) return null
  const visibleReasons = reasons.slice(0, 3)
  const hiddenReasons = reasons.length - visibleReasons.length
  return {
    label: "Why suspicious",
    value: `${highRisk ? "High risk" : "Elevated risk"} — ${visibleReasons.join("; ")}${hiddenReasons > 0 ? ` (+${hiddenReasons} more)` : ""}`,
    tone: highRisk ? "danger" : "warning"
  }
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

  const withConsensus = consolidateProviderConsensus(rawFacts)
  const deduped = dedupeIntelFields(
    withConsensus.map((fact) => ({ ...fact, section: undefined }))
  ).map(({ section: _section, ...fact }) => fact)
  const summary = buildSuspicionSummary(deduped)
  return [summary, ...disambiguateLabels(deduped)].filter(
    (fact): fact is UnifiedIntelFact => fact !== null
  )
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

const quickFactPriority = (fact: UnifiedIntelFact): number => {
  if (fact.label === "Why suspicious") return 0
  if (/^Reported IP \d+$/.test(fact.label)) return 6
  if (fact.label.endsWith(" status")) return 3
  if (fact.tone === "danger" || fact.tone === "warning") return 1
  if (/^(?:IOC|IP|Domain|URL|CVE|SHA-?256)$/.test(fact.label)) return 2
  return 4
}

/** Selects a bounded initial view without burying high-confidence signals. */
export const splitUnifiedIntelFacts = (
  facts: UnifiedIntelFact[],
  initialCount = DEFAULT_INITIAL_INTEL_FACT_COUNT
): UnifiedIntelFactGroups => {
  const safeCount = Math.max(0, Math.floor(initialCount))
  const ranked = facts
    .map((fact, index) => ({ fact, index }))
    .sort(
      (first, second) =>
        quickFactPriority(first.fact) - quickFactPriority(second.fact) ||
        first.index - second.index
    )
    .map(({ fact }) => fact)
  return {
    initial: ranked.slice(0, safeCount),
    additional: ranked.slice(safeCount)
  }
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

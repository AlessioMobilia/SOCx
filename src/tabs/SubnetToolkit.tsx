import {
  ArrowDownTrayIcon,
  ArrowPathIcon,
  ClipboardDocumentListIcon,
  InformationCircleIcon,
  PlayCircleIcon,
  ShieldExclamationIcon,
  TrashIcon
} from "@heroicons/react/24/outline"
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react"

import { sendToBackground } from "@plasmohq/messaging"
import { Storage } from "@plasmohq/storage"

import "../styles/tailwind.css"

import { writeIntelClipboardText } from "../utility/clipboard"
import {
  calculateIPNetwork,
  extractNetworkTargets,
  formatBigInt,
  formatIPNetworkInfo,
  formatNetworkTargetList,
  type IPNetworkInfo
} from "../utility/ipCalculator"
import {
  DEFAULT_IPAPI_ENABLED,
  DEFAULT_IPINFO_ENABLED,
  formatIpEnrichment,
  getIpapiFacts,
  getIpinfoFacts,
  IPAPI_ENABLED_KEY,
  IPINFO_API_KEY,
  IPINFO_ENABLED_KEY,
  resolveIpapiPreference,
  resolveIpinfoPreference
} from "../utility/ipEnrichment"
import { ensureIsDarkMode, persistIsDarkMode } from "../utility/theme"
import {
  filterAbuseReportedAddresses,
  formatAbuseIPDBData,
  formatSubnetAbuseData
} from "../utility/utils"

type NetworkGroup = {
  info: IPNetworkInfo
  members: string[]
  hasExplicitPrefix: boolean
}

type AbusePayload = {
  data?: any
  ipDetails?: any
  Ipapi?: any
  IPinfo?: any
  error?: string
  isPrivate?: boolean
  skipped?: boolean
}

type AbuseResponse = {
  results?: Record<string, AbusePayload>
  ipResults?: Record<string, AbusePayload>
  error?: string
}

type ResultFilter = "all" | "flagged"

const storage = new Storage({ area: "local" })
const INPUT_KEY = "subnetToolkitInput"
const PREFILL_KEY = "subnetCheckPrefill"
const LOOKBACK_DAYS = 30

const clamp = (value: number, min: number, max: number, fallback: number) =>
  Number.isFinite(value)
    ? Math.min(max, Math.max(min, Math.round(value)))
    : fallback

const getTodayDateString = () => new Date().toISOString().split("T")[0]

const readAbuseCounter = async (): Promise<number> => {
  if (typeof chrome === "undefined" || !chrome.storage?.local?.get) return 0
  const key = `Abuse_${getTodayDateString()}`
  return new Promise((resolve) => {
    chrome.storage.local.get([key], (items) =>
      resolve(Number(items?.[key]) || 0)
    )
  })
}

const getIpData = (payload: AbusePayload | undefined) => payload?.data?.data
const getSubnetData = (payload: AbusePayload | undefined) => payload?.data?.data

const getSubnetReportedAddresses = (
  payload: AbusePayload | undefined,
  confidenceMinimum: number
): any[] =>
  filterAbuseReportedAddresses(
    getSubnetData(payload)?.reportedAddress,
    confidenceMinimum
  )

const formatAbuseDateTime = (value: unknown): string => {
  if (!value) return ""
  const date = new Date(String(value))
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString()
}

const formatAbuseHostnames = (value: unknown): string =>
  Array.isArray(value) ? value.filter(Boolean).join(", ") : ""

const AbuseFact = ({
  label,
  value
}: {
  label: string
  value: React.ReactNode
}) => {
  if (value === null || value === undefined || value === "") return null
  return (
    <div className="min-w-0 rounded-lg bg-white/70 px-2 py-1.5 dark:bg-socx-night-soft/60">
      <p className="text-[9px] font-semibold uppercase tracking-[0.12em] text-socx-muted dark:text-socx-muted-dark">
        {label}
      </p>
      <p className="mt-0.5 break-words text-[11px] font-medium">{value}</p>
    </div>
  )
}

const AbuseDetails = ({ data }: { data: any }) => {
  if (!data) return null
  const reports = Array.isArray(data.reports) ? data.reports.slice(0, 5) : []
  const country =
    data.countryName && data.countryCode
      ? `${data.countryName} (${data.countryCode})`
      : data.countryName || data.countryCode
  return (
    <div className="mt-2 border-t border-socx-border-light pt-2 dark:border-socx-border-dark">
      <div className="grid gap-1.5 sm:grid-cols-2">
        <AbuseFact
          label="Abuse score"
          value={`${Number(data.abuseConfidenceScore) || 0}%`}
        />
        <AbuseFact label="Reports" value={data.totalReports ?? 0} />
        <AbuseFact label="Distinct reporters" value={data.numDistinctUsers} />
        <AbuseFact
          label="Last report"
          value={formatAbuseDateTime(data.lastReportedAt)}
        />
        <AbuseFact label="Country" value={country} />
        <AbuseFact label="ISP" value={data.isp} />
        <AbuseFact label="Usage" value={data.usageType} />
        <AbuseFact label="Domain" value={data.domain} />
        <AbuseFact
          label="Hostnames"
          value={formatAbuseHostnames(data.hostnames)}
        />
        <AbuseFact label="IP version" value={data.ipVersion} />
        <AbuseFact
          label="Public address"
          value={
            data.isPublic === true ? "Yes" : data.isPublic === false ? "No" : ""
          }
        />
        <AbuseFact
          label="Whitelisted"
          value={
            data.isWhitelisted === true
              ? "Yes"
              : data.isWhitelisted === false
                ? "No"
                : "Not evaluated"
          }
        />
        <AbuseFact
          label="TOR"
          value={
            data.isTor === true
              ? "Detected"
              : data.isTor === false
                ? "Not detected"
                : ""
          }
        />
      </div>
      {reports.length > 0 && (
        <details className="mt-2 rounded-lg border border-dashed border-socx-border-light px-2 py-1.5 dark:border-socx-border-dark">
          <summary className="cursor-pointer text-[11px] font-semibold">
            Recent reports ({Math.min(reports.length, 5)})
          </summary>
          <div className="mt-2 space-y-1.5">
            {reports.map((report: any, index: number) => (
              <div
                key={`${report.reportedAt ?? "report"}-${index}`}
                className="rounded-lg bg-socx-cloud-soft/70 px-2 py-1.5 dark:bg-socx-panel/70">
                <p className="font-semibold">
                  {formatAbuseDateTime(report.reportedAt) ||
                    `Report ${index + 1}`}
                </p>
                {report.comment && (
                  <p className="mt-0.5 break-words">{report.comment}</p>
                )}
                <p className="mt-0.5 text-[10px] text-socx-muted dark:text-socx-muted-dark">
                  {Array.isArray(report.categories) &&
                  report.categories.length > 0
                    ? `Categories: ${report.categories.join(", ")}`
                    : "Categories unavailable"}
                  {report.reporterCountryName || report.reporterCountryCode
                    ? ` • Reporter: ${report.reporterCountryName || report.reporterCountryCode}`
                    : ""}
                </p>
              </div>
            ))}
          </div>
        </details>
      )}
    </div>
  )
}

const EnrichmentDetails = ({
  payload,
  provider
}: {
  payload: any
  provider: "IP-API" | "IPinfo"
}) => {
  if (!payload) return null
  if (payload.error) {
    return (
      <p className="mt-1 text-[11px] text-rose-700 dark:text-rose-300">
        {payload.error}
      </p>
    )
  }
  const facts =
    provider === "IP-API" ? getIpapiFacts(payload) : getIpinfoFacts(payload)
  if (facts.length === 0) return null
  return (
    <div className="mt-2 grid gap-1.5 sm:grid-cols-2">
      {facts.map((fact) => (
        <AbuseFact
          key={`${provider}-${fact.label}`}
          label={fact.label}
          value={fact.value}
        />
      ))}
    </div>
  )
}

const isIpFlagged = (
  payload: AbusePayload | undefined,
  confidenceMinimum: number
): boolean => {
  const data = getIpData(payload)
  const enrichmentFlagged = [
    ...getIpapiFacts(payload?.Ipapi),
    ...getIpinfoFacts(payload?.IPinfo)
  ].some((fact) => fact.signal)
  if (!data) return enrichmentFlagged
  const score = Number(data.abuseConfidenceScore) || 0
  const reports = Number(data.totalReports) || 0
  const abuseFlagged =
    confidenceMinimum > 0
      ? score >= confidenceMinimum
      : score > 0 || reports > 0
  return abuseFlagged || enrichmentFlagged
}

const isSubnetFlagged = (
  payload: AbusePayload | undefined,
  confidenceMinimum: number
): boolean => getSubnetReportedAddresses(payload, confidenceMinimum).length > 0

const subnetStatus = (
  payload: AbusePayload | undefined,
  isLoading: boolean,
  confidenceMinimum: number
) => {
  if (payload?.error) {
    return payload.skipped
      ? { label: "Not checked", tone: "neutral" }
      : { label: "Error", tone: "error" }
  }
  const data = getSubnetData(payload)
  if (data && Array.isArray(data.reportedAddress)) {
    const count = getSubnetReportedAddresses(payload, confidenceMinimum).length
    return count > 0
      ? {
          label: `${count} reported IP${count === 1 ? "" : "s"}`,
          tone: "flagged"
        }
      : { label: "No reported IPs", tone: "clean" }
  }
  return { label: isLoading ? "Checking…" : "Not checked", tone: "neutral" }
}

const STATUS_TONE: Record<string, string> = {
  clean: "bg-emerald-500/20 text-emerald-900 dark:text-emerald-100",
  flagged: "bg-amber-500/25 text-amber-900 dark:text-amber-100",
  error: "bg-rose-500/20 text-rose-900 dark:text-rose-100",
  neutral:
    "bg-socx-cloud-soft text-socx-muted dark:bg-socx-panel/70 dark:text-socx-muted-dark"
}

const InfoField = ({
  help,
  label,
  value
}: {
  help: string
  label: string
  value: React.ReactNode
}) => (
  <div className="relative min-w-0 rounded-xl border border-dashed border-socx-border-light px-3 py-2 dark:border-socx-border-dark">
    <div className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-[0.16em] text-socx-muted dark:text-socx-muted-dark">
      <span>{label}</span>
      <span className="group relative normal-case tracking-normal">
        <button
          type="button"
          title={help}
          aria-label={`About ${label}: ${help}`}
          className="flex rounded-full text-socx-muted transition hover:text-socx-accent focus-visible:outline-none focus-visible:text-socx-accent">
          <InformationCircleIcon className="h-3.5 w-3.5" />
        </button>
        <span
          role="tooltip"
          className="pointer-events-none absolute left-0 top-full z-30 mt-1 hidden w-56 rounded-lg border border-socx-border-light bg-white px-3 py-2 text-[11px] font-normal leading-4 normal-case tracking-normal text-socx-ink shadow-lg group-hover:block group-focus-within:block dark:border-socx-border-dark dark:bg-socx-night-soft dark:text-white">
          {help}
        </span>
      </span>
    </div>
    <p className="mt-1 break-all font-mono text-xs font-semibold">{value}</p>
  </div>
)

const SubnetToolkit = () => {
  const [inputText, setInputText] = useState("")
  const [ipv4Prefix, setIpv4Prefix] = useState(24)
  const [ipv6Prefix, setIpv6Prefix] = useState(64)
  const [confidenceMinimum, setConfidenceMinimum] = useState(0)
  const [checkIndividualIps, setCheckIndividualIps] = useState(true)
  const [checkSubnetBlocks, setCheckSubnetBlocks] = useState(true)
  const [hasPaidAbusePlan, setHasPaidAbusePlan] = useState(false)
  const [ipapiEnabled, setIpapiEnabled] = useState(DEFAULT_IPAPI_ENABLED)
  const [ipinfoEnabled, setIpinfoEnabled] = useState(DEFAULT_IPINFO_ENABLED)
  const [hasIpinfoApiKey, setHasIpinfoApiKey] = useState(false)
  const [subnetResults, setSubnetResults] = useState<
    Record<string, AbusePayload>
  >({})
  const [ipResults, setIpResults] = useState<Record<string, AbusePayload>>({})
  const [isLoading, setIsLoading] = useState(false)
  const [message, setMessage] = useState("")
  const [isDarkMode, setIsDarkMode] = useState(true)
  const [themeLoaded, setThemeLoaded] = useState(false)
  const [dailyCount, setDailyCount] = useState(0)
  const [resultFilter, setResultFilter] = useState<ResultFilter>("all")
  const requestVersion = useRef(0)

  const targets = useMemo(
    () => extractNetworkTargets(inputText, ipv4Prefix, ipv6Prefix),
    [inputText, ipv4Prefix, ipv6Prefix]
  )

  const groups = useMemo<NetworkGroup[]>(() => {
    const grouped = new Map<string, NetworkGroup>()
    for (const target of targets) {
      const info = calculateIPNetwork(target.address, target.prefix)
      if (!info) continue
      const existing = grouped.get(info.cidr)
      if (existing) {
        if (!existing.members.includes(info.inputAddress)) {
          existing.members.push(info.inputAddress)
        }
        existing.hasExplicitPrefix ||= target.explicitPrefix
      } else {
        grouped.set(info.cidr, {
          info,
          members: [info.inputAddress],
          hasExplicitPrefix: target.explicitPrefix
        })
      }
    }
    return Array.from(grouped.values()).sort((a, b) => {
      if (a.info.version !== b.info.version)
        return a.info.version - b.info.version
      return a.info.cidr.localeCompare(b.info.cidr, undefined, {
        numeric: true
      })
    })
  }, [targets])

  const individualIps = useMemo(
    () =>
      Array.from(
        new Set(
          targets
            .filter((target) => !target.explicitPrefix)
            .map((target) => target.address)
        )
      ),
    [targets]
  )

  const inputAddresses = useMemo(
    () => Array.from(new Set(targets.map((target) => target.address))),
    [targets]
  )

  const groupIsFlagged = useCallback(
    (group: NetworkGroup) =>
      isSubnetFlagged(subnetResults[group.info.cidr], confidenceMinimum) ||
      group.members.some((ip) => isIpFlagged(ipResults[ip], confidenceMinimum)),
    [confidenceMinimum, ipResults, subnetResults]
  )

  const flaggedGroups = useMemo(
    () => groups.filter(groupIsFlagged),
    [groupIsFlagged, groups]
  )
  const visibleGroups = resultFilter === "flagged" ? flaggedGroups : groups

  const counts = useMemo(
    () => ({
      ipv4: targets.filter((target) => !target.address.includes(":")).length,
      ipv6: targets.filter((target) => target.address.includes(":")).length,
      public: targets.filter((target) => {
        const info = calculateIPNetwork(target.address, target.prefix)
        return info?.isPublic
      }).length
    }),
    [targets]
  )

  const unsupportedSubnetCount = useMemo(
    () =>
      hasPaidAbusePlan
        ? 0
        : groups.filter(
            ({ info }) =>
              (info.version === 4 && info.prefix < 24) ||
              (info.version === 6 && info.prefix < 64)
          ).length,
    [groups, hasPaidAbusePlan]
  )

  const refreshCounter = useCallback(async () => {
    setDailyCount(await readAbuseCounter())
  }, [])

  useEffect(() => {
    const load = async () => {
      try {
        const [
          savedInput,
          legacyInput,
          checkInput,
          prefill,
          savedV4,
          savedV6,
          savedConfidence,
          savedPaidPlan,
          savedWorkspaceIpapi,
          savedGlobalIpapi,
          savedWorkspaceIpinfo,
          savedGlobalIpinfo,
          savedIpinfoKey,
          savedTheme
        ] = await Promise.all([
          storage.get<string>(INPUT_KEY),
          storage.get<string>("subnetExtractorInput"),
          storage.get<string>("subnetCheckInput"),
          storage.get<string[]>(PREFILL_KEY),
          storage.get<number>("subnetExtractorIpv4"),
          storage.get<number>("subnetExtractorIpv6"),
          storage.get<number>("subnetCheckConfidence"),
          storage.get<boolean>("abuseIPDBPaidPlan"),
          storage.get<boolean>("subnetIpapiEnabled"),
          storage.get<boolean>(IPAPI_ENABLED_KEY),
          storage.get<boolean>("subnetIpinfoEnabled"),
          storage.get<boolean>(IPINFO_ENABLED_KEY),
          storage.get<string>(IPINFO_API_KEY),
          ensureIsDarkMode()
        ])
        const initial =
          Array.isArray(prefill) && prefill.length > 0
            ? prefill.join("\n")
            : (savedInput ?? legacyInput ?? checkInput ?? "")
        setInputText(initial)
        if (typeof savedV4 === "number")
          setIpv4Prefix(clamp(savedV4, 0, 32, 24))
        if (typeof savedV6 === "number")
          setIpv6Prefix(clamp(savedV6, 0, 128, 64))
        if (typeof savedConfidence === "number") {
          setConfidenceMinimum(clamp(savedConfidence, 0, 100, 0))
        }
        setHasPaidAbusePlan(savedPaidPlan === true)
        setIpapiEnabled(
          typeof savedWorkspaceIpapi === "boolean"
            ? savedWorkspaceIpapi
            : resolveIpapiPreference(savedGlobalIpapi)
        )
        const hasIpinfoKey = Boolean(savedIpinfoKey?.trim())
        setHasIpinfoApiKey(hasIpinfoKey)
        setIpinfoEnabled(
          typeof savedWorkspaceIpinfo === "boolean"
            ? savedWorkspaceIpinfo && hasIpinfoKey
            : resolveIpinfoPreference(savedGlobalIpinfo, hasIpinfoKey)
        )
        if (Array.isArray(prefill) && prefill.length > 0)
          await storage.remove(PREFILL_KEY)
        setIsDarkMode(savedTheme)
      } finally {
        setThemeLoaded(true)
      }
    }
    load().catch((error) =>
      console.error("Unable to load subnet workspace:", error)
    )
    refreshCounter()
  }, [refreshCounter])

  useEffect(() => {
    storage.set(INPUT_KEY, inputText)
  }, [inputText])

  useEffect(() => {
    storage.set("subnetExtractorIpv4", ipv4Prefix)
    storage.set("subnetExtractorIpv6", ipv6Prefix)
  }, [ipv4Prefix, ipv6Prefix])

  useEffect(() => {
    storage.set("subnetCheckConfidence", confidenceMinimum)
  }, [confidenceMinimum])

  useEffect(() => {
    storage.set("abuseIPDBPaidPlan", hasPaidAbusePlan)
  }, [hasPaidAbusePlan])

  useEffect(() => {
    storage.set("subnetIpapiEnabled", ipapiEnabled)
  }, [ipapiEnabled])

  useEffect(() => {
    storage.set("subnetIpinfoEnabled", ipinfoEnabled)
  }, [ipinfoEnabled])

  useEffect(() => {
    requestVersion.current += 1
    setSubnetResults({})
    setIpResults({})
    setResultFilter("all")
  }, [inputText, ipv4Prefix, ipv6Prefix])

  useEffect(() => {
    if (!themeLoaded) return
    persistIsDarkMode(isDarkMode)
    document.body.className = isDarkMode ? "dark-mode" : "light-mode"
  }, [isDarkMode, themeLoaded])

  useEffect(() => {
    if (typeof chrome === "undefined" || !chrome.storage?.onChanged) return
    const listener: Parameters<
      typeof chrome.storage.onChanged.addListener
    >[0] = (changes, area) => {
      if (area !== "local") return
      if (typeof changes.isDarkMode?.newValue === "boolean") {
        setIsDarkMode(changes.isDarkMode.newValue)
      }
      const counterKey = `Abuse_${getTodayDateString()}`
      if (changes[counterKey])
        setDailyCount(Number(changes[counterKey].newValue) || 0)
    }
    chrome.storage.onChanged.addListener(listener)
    return () => chrome.storage.onChanged.removeListener(listener)
  }, [])

  const normalizeWorkspace = () => {
    if (targets.length === 0) {
      setMessage("No valid IPv4, IPv6 or CIDR targets detected.")
      return
    }
    setInputText(
      targets
        .map((target) =>
          target.explicitPrefix
            ? `${target.address}/${target.prefix}`
            : target.address
        )
        .join("\n")
    )
    setMessage(
      `${targets.length} unique target${targets.length === 1 ? "" : "s"} normalized.`
    )
  }

  const ingestFiles = (files: FileList | null) => {
    if (!files?.length) return
    Array.from(files).forEach((file) => {
      const reader = new FileReader()
      reader.onload = (event) => {
        const content = String(event.target?.result ?? "")
        setInputText((current) =>
          [current.trim(), content.trim()].filter(Boolean).join("\n")
        )
        setMessage(`Imported ${file.name}.`)
      }
      reader.onerror = () => setMessage(`Unable to read ${file.name}.`)
      reader.readAsText(file)
    })
  }

  const runAbuseCheck = async () => {
    if (groups.length === 0) {
      setMessage(
        "Add at least one valid IP address or subnet before running the check."
      )
      return
    }
    if (!checkIndividualIps && !checkSubnetBlocks) {
      setMessage("Enable individual IP checks, subnet checks, or both.")
      return
    }

    const version = requestVersion.current
    setIsLoading(true)
    setMessage("IP intelligence analysis in progress…")
    try {
      const response = await sendToBackground<
        {
          subnets: string[]
          ips: string[]
          maxAgeInDays: number
          allowLargerSubnets?: boolean
          includeIpapi: boolean
          includeIpinfo: boolean
        },
        AbuseResponse
      >({
        name: "check-subnet-abuse",
        body: {
          subnets: checkSubnetBlocks
            ? groups.map((group) => group.info.cidr)
            : [],
          ips: checkIndividualIps ? individualIps : [],
          maxAgeInDays: LOOKBACK_DAYS,
          allowLargerSubnets: hasPaidAbusePlan,
          includeIpapi: ipapiEnabled,
          includeIpinfo: ipinfoEnabled
        }
      })
      if (version !== requestVersion.current) return
      setSubnetResults(response?.results ?? {})
      setIpResults(response?.ipResults ?? {})
      if (response?.error) {
        setMessage(response.error)
      } else {
        const payloads = [
          ...Object.values(response?.results ?? {}),
          ...Object.values(response?.ipResults ?? {})
        ]
        const checked = payloads.filter(
          (payload) =>
            payload.data ||
            (payload.Ipapi && !payload.Ipapi.error) ||
            (payload.IPinfo && !payload.IPinfo.error)
        ).length
        const skipped = payloads.filter((payload) => payload.skipped).length
        const failed = payloads.reduce(
          (count, payload) =>
            count +
            (payload.error && !payload.skipped ? 1 : 0) +
            (payload.Ipapi?.error ? 1 : 0) +
            (payload.IPinfo?.error ? 1 : 0),
          0
        )
        setMessage(
          `IP intelligence completed: ${checked} targets enriched, ${skipped} skipped, ${failed} provider failures.`
        )
      }
      await refreshCounter()
    } catch (error) {
      console.error("Subnet workspace check failed:", error)
      if (version === requestVersion.current) {
        setMessage("Unable to complete the IP intelligence analysis.")
      }
    } finally {
      if (version === requestVersion.current) setIsLoading(false)
    }
  }

  const formatIpIntel = (ip: string): string => {
    const payload = ipResults[ip]
    if (!payload) return ""
    const sections = [
      payload.error
        ? `AbuseIPDB\n- Status: ${payload.error}`
        : formatAbuseIPDBData(payload.data),
      payload.Ipapi?.error
        ? `IP-API\n- Status: ${payload.Ipapi.error}`
        : formatIpEnrichment("IP-API", payload.Ipapi),
      payload.IPinfo?.error
        ? `IPinfo\n- Status: ${payload.IPinfo.error}`
        : formatIpEnrichment("IPinfo", payload.IPinfo)
    ].filter(Boolean)
    return sections.length > 0
      ? `## ${ip} — IP intelligence\n${sections.join("\n\n")}`
      : ""
  }

  const formatGroup = (group: NetworkGroup, flaggedOnly = false): string => {
    const sections = [formatIPNetworkInfo(group.info, group.members)]
    const subnetPayload = subnetResults[group.info.cidr]
    if (!flaggedOnly || isSubnetFlagged(subnetPayload, confidenceMinimum)) {
      if (subnetPayload?.error) {
        sections.push(`AbuseIPDB subnet status: ${subnetPayload.error}`)
      } else {
        const formatted = formatSubnetAbuseData(
          subnetPayload?.data,
          confidenceMinimum
        )
        if (formatted) sections.push(formatted)
        const representative = formatAbuseIPDBData(subnetPayload?.ipDetails)
        if (representative) {
          sections.push(
            `Representative IP details\n${representative.replace(/^AbuseIPDB\r?\n/, "")}`
          )
        }
      }
    }
    for (const ip of group.members) {
      if (!flaggedOnly || isIpFlagged(ipResults[ip], confidenceMinimum)) {
        const formatted = formatIpIntel(ip)
        if (formatted) sections.push(formatted)
      }
    }
    return sections.filter(Boolean).join("\n\n")
  }

  const copyReport = async (selected: NetworkGroup[], flaggedOnly = false) => {
    if (selected.length === 0) {
      setMessage(
        flaggedOnly
          ? "No flagged results to copy."
          : "No subnet information to copy."
      )
      return
    }
    const report = selected
      .map((group) => formatGroup(group, flaggedOnly))
      .join("\n\n---\n\n")
    await writeIntelClipboardText(report, {
      successMessage: `✔️ ${flaggedOnly ? "Flagged" : "Subnet"} report copied`,
      errorMessage: "❌ Unable to copy the report"
    })
  }

  const copyTargets = async () => {
    const payload = formatNetworkTargetList(
      groups.map((group) => group.info.cidr),
      inputAddresses
    )
    if (!payload) {
      setMessage("No subnet or input IP targets to copy.")
      return
    }
    await writeIntelClipboardText(payload, {
      successMessage: "✔️ Subnets and input IPs copied",
      errorMessage: "❌ Unable to copy the target lists"
    })
  }

  const exportReport = () => {
    if (groups.length === 0) return
    const blob = new Blob(
      [groups.map((group) => formatGroup(group)).join("\n\n---\n\n")],
      {
        type: "text/plain;charset=utf-8"
      }
    )
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement("a")
    anchor.href = url
    anchor.download = `SOCx_ip_subnets_${getTodayDateString()}.txt`
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    URL.revokeObjectURL(url)
    setMessage("Report exported as TXT.")
  }

  return (
    <div className="min-h-screen bg-socx-cloud px-4 py-6 font-inter text-socx-ink dark:bg-socx-night dark:text-white">
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-6">
        <header className="rounded-socx-lg border border-socx-border-light bg-white/90 p-6 dark:border-socx-border-dark dark:bg-socx-night-soft/80">
          <p className="text-xs font-semibold uppercase tracking-[0.4em] text-socx-muted dark:text-socx-muted-dark">
            SOCx
          </p>
          <h1 className="mt-1 text-2xl font-semibold">
            IP &amp; Subnet Intelligence
          </h1>
          <p className="text-sm text-socx-muted dark:text-socx-muted-dark">
            Extract IPs and CIDR blocks, calculate complete network details and
            triage public IPs with AbuseIPDB, IP-API and IPinfo.
          </p>
        </header>

        <div className="grid gap-6 lg:grid-cols-2">
          <section className="space-y-4 rounded-socx-lg border border-socx-border-light bg-white/90 p-5 dark:border-socx-border-dark dark:bg-socx-night-soft/80">
            <div className="flex items-center justify-between gap-3">
              <div>
                <p className="text-sm font-semibold">IP workspace</p>
                <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                  Paste IPs, CIDRs, defanged indicators or raw text.
                </p>
              </div>
              <button
                type="button"
                onClick={normalizeWorkspace}
                disabled={!inputText.trim() || isLoading}
                className="inline-flex items-center gap-1 rounded-full border border-socx-border-light px-3 py-1 text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted transition hover:border-socx-accent hover:text-socx-accent disabled:opacity-40 dark:border-socx-border-dark">
                <ArrowPathIcon className="h-3.5 w-3.5" /> Normalize
              </button>
            </div>
            <textarea
              value={inputText}
              onChange={(event) => setInputText(event.target.value)}
              rows={12}
              placeholder={"8.8.8.8\n203.0.113.18/28\n2001:4860:4860::8888"}
              className="socx-scroll w-full rounded-2xl border border-socx-border-light bg-white/95 px-4 py-3 font-mono text-sm text-socx-ink outline-none transition focus:border-socx-accent focus:ring-2 focus:ring-socx-accent/40 dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white"
            />
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="space-y-1 text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                IPv4 default prefix
                <input
                  type="number"
                  min={0}
                  max={32}
                  value={ipv4Prefix}
                  onChange={(event) =>
                    setIpv4Prefix(clamp(Number(event.target.value), 0, 32, 24))
                  }
                  className="mt-1 w-full rounded-xl border border-socx-border-light bg-white px-3 py-2 text-sm text-socx-ink outline-none focus:border-socx-accent dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white"
                />
              </label>
              <label className="space-y-1 text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                IPv6 default prefix
                <input
                  type="number"
                  min={0}
                  max={128}
                  value={ipv6Prefix}
                  onChange={(event) =>
                    setIpv6Prefix(clamp(Number(event.target.value), 0, 128, 64))
                  }
                  className="mt-1 w-full rounded-xl border border-socx-border-light bg-white px-3 py-2 text-sm text-socx-ink outline-none focus:border-socx-accent dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white"
                />
              </label>
            </div>
            <div className="grid gap-3 sm:grid-cols-4">
              {[
                { label: "Targets", value: targets.length },
                { label: "IPv4", value: counts.ipv4 },
                { label: "IPv6", value: counts.ipv6 },
                { label: "Public", value: counts.public }
              ].map((item) => (
                <div
                  key={item.label}
                  className="rounded-xl border border-dashed border-socx-border-light px-3 py-2 text-center dark:border-socx-border-dark">
                  <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                    {item.label}
                  </p>
                  <p className="text-lg font-semibold">{item.value}</p>
                </div>
              ))}
            </div>
          </section>

          <section className="space-y-4 rounded-socx-lg border border-socx-border-light bg-white/90 p-5 dark:border-socx-border-dark dark:bg-socx-night-soft/80">
            <div>
              <label className="flex items-center gap-2 text-sm font-semibold">
                <ArrowDownTrayIcon className="h-4 w-4 text-socx-muted" />
                Import files
              </label>
              <input
                type="file"
                multiple
                accept=".txt,.csv,.tsv,.log,.json,.md,text/plain"
                onChange={(event) => {
                  ingestFiles(event.target.files)
                  event.target.value = ""
                }}
                className="mt-2 block w-full text-sm text-socx-muted file:mr-4 file:rounded-full file:border-0 file:bg-socx-accent file:px-4 file:py-2 file:text-sm file:font-semibold file:text-socx-ink hover:file:bg-socx-accent-strong"
              />
            </div>
            <div className="space-y-3 rounded-2xl border border-socx-border-light bg-white/80 p-4 dark:border-socx-border-dark dark:bg-socx-panel/50">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-semibold">
                    IP intelligence analysis
                  </p>
                  <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                    Reports from the last {LOOKBACK_DAYS} days.
                  </p>
                </div>
                <span className="rounded-full bg-rose-500/20 px-3 py-1 text-xs font-semibold text-rose-900 dark:text-rose-100">
                  Today {dailyCount}
                </span>
              </div>
              {[
                {
                  label: "Check individual input IPs",
                  checked: checkIndividualIps,
                  set: setCheckIndividualIps
                },
                {
                  label: "Check derived subnet blocks",
                  checked: checkSubnetBlocks,
                  set: setCheckSubnetBlocks
                }
              ].map((option) => (
                <label
                  key={option.label}
                  className="flex cursor-pointer items-center justify-between rounded-xl border border-socx-border-light px-3 py-2 text-sm dark:border-socx-border-dark">
                  {option.label}
                  <input
                    type="checkbox"
                    checked={option.checked}
                    onChange={(event) => option.set(event.target.checked)}
                    className="h-4 w-4 rounded border-socx-border-light text-socx-accent focus:ring-socx-accent"
                  />
                </label>
              ))}
              <div className="grid gap-2 sm:grid-cols-2">
                {[
                  {
                    label: "IP-API enrichment",
                    helper: "Free anonymous lookup; enabled by default.",
                    checked: ipapiEnabled,
                    disabled: false,
                    set: setIpapiEnabled
                  },
                  {
                    label: "IPinfo enrichment",
                    helper: hasIpinfoApiKey
                      ? "Uses the token and plan configured in Options."
                      : "Add an IPinfo token in Options to enable it.",
                    checked: ipinfoEnabled,
                    disabled: !hasIpinfoApiKey,
                    set: setIpinfoEnabled
                  }
                ].map((provider) => (
                  <label
                    key={provider.label}
                    className={`flex items-start justify-between gap-3 rounded-xl border border-socx-border-light px-3 py-2 text-sm dark:border-socx-border-dark ${provider.disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer"}`}>
                    <span>
                      <span className="block font-semibold">
                        {provider.label}
                      </span>
                      <span className="block text-xs text-socx-muted dark:text-socx-muted-dark">
                        {provider.helper}
                      </span>
                    </span>
                    <input
                      type="checkbox"
                      checked={provider.checked}
                      disabled={provider.disabled}
                      onChange={(event) => provider.set(event.target.checked)}
                      className="mt-0.5 h-4 w-4 shrink-0 rounded border-socx-border-light text-socx-accent focus:ring-socx-accent"
                    />
                  </label>
                ))}
              </div>
              <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                Free plan: IPv4 /24–/32 and IPv6 /64–/128. Paid mode sends
                larger ranges and lets AbuseIPDB enforce the limits of your
                subscription.
              </p>
              <label className="flex cursor-pointer items-start justify-between gap-3 rounded-xl border border-socx-border-light px-3 py-2 text-sm dark:border-socx-border-dark">
                <span>
                  <span className="block font-semibold">
                    Paid AbuseIPDB plan
                  </span>
                  <span className="block text-xs text-socx-muted dark:text-socx-muted-dark">
                    Allow larger block requests in this workspace, Bulk Check
                    and the floating button.
                  </span>
                </span>
                <input
                  type="checkbox"
                  checked={hasPaidAbusePlan}
                  onChange={(event) =>
                    setHasPaidAbusePlan(event.target.checked)
                  }
                  className="mt-0.5 h-4 w-4 shrink-0 rounded border-socx-border-light text-socx-accent focus:ring-socx-accent"
                />
              </label>
              {checkSubnetBlocks && unsupportedSubnetCount > 0 && (
                <p className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-100">
                  {unsupportedSubnetCount} derived block
                  {unsupportedSubnetCount === 1 ? " is" : "s are"} too large for
                  a block check and will be skipped.
                </p>
              )}
              <label className="block text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                Minimum confidence
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={confidenceMinimum}
                  onChange={(event) =>
                    setConfidenceMinimum(
                      clamp(Number(event.target.value), 0, 100, 0)
                    )
                  }
                  className="mt-1 w-full rounded-xl border border-socx-border-light bg-white px-3 py-2 text-sm text-socx-ink outline-none focus:border-socx-accent dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white"
                />
                <span className="mt-1 block normal-case tracking-normal text-socx-muted dark:text-socx-muted-dark">
                  0 includes any reported activity. A higher value keeps only
                  IPs whose AbuseIPDB confidence score reaches the threshold; it
                  filters subnet results and individual-IP verdicts.
                </span>
              </label>
            </div>
            <button
              type="button"
              onClick={runAbuseCheck}
              disabled={isLoading || groups.length === 0}
              className="flex w-full items-center justify-center gap-2 rounded-full bg-socx-accent px-4 py-3 text-sm font-semibold text-socx-ink transition hover:bg-socx-accent-strong disabled:cursor-not-allowed disabled:opacity-40">
              <PlayCircleIcon className="h-5 w-5" />
              {isLoading ? "Checking intelligence…" : "Run IP intelligence"}
            </button>
            <div className="grid gap-2 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => {
                  setInputText("")
                  setMessage("")
                }}
                disabled={isLoading}
                className="inline-flex items-center justify-center gap-2 rounded-full border border-socx-border-light px-4 py-2 text-sm font-semibold transition hover:border-socx-accent hover:text-socx-accent disabled:opacity-40 dark:border-socx-border-dark">
                <TrashIcon className="h-4 w-4" />
                Clear list
              </button>
              <button
                type="button"
                onClick={exportReport}
                disabled={groups.length === 0}
                className="inline-flex items-center justify-center gap-2 rounded-full border border-socx-border-light px-4 py-2 text-sm font-semibold transition hover:border-socx-accent hover:text-socx-accent disabled:opacity-40 dark:border-socx-border-dark">
                <ArrowDownTrayIcon className="h-4 w-4" />
                Export TXT
              </button>
              <button
                type="button"
                onClick={() => copyReport(groups)}
                disabled={groups.length === 0}
                className="inline-flex items-center justify-center gap-2 rounded-full border border-socx-border-light px-4 py-2 text-sm font-semibold transition hover:border-socx-accent hover:text-socx-accent disabled:opacity-40 dark:border-socx-border-dark">
                <ClipboardDocumentListIcon className="h-4 w-4" />
                Copy all
              </button>
              <button
                type="button"
                onClick={copyTargets}
                disabled={groups.length === 0}
                className="inline-flex items-center justify-center gap-2 rounded-full border border-socx-border-light px-4 py-2 text-sm font-semibold transition hover:border-socx-accent hover:text-socx-accent disabled:opacity-40 dark:border-socx-border-dark">
                <ClipboardDocumentListIcon className="h-4 w-4" />
                Copy targets
              </button>
              <button
                type="button"
                onClick={() => copyReport(flaggedGroups, true)}
                disabled={flaggedGroups.length === 0}
                className="inline-flex items-center justify-center gap-2 rounded-full border border-rose-500/50 px-4 py-2 text-sm font-semibold text-rose-700 transition hover:bg-rose-500/10 disabled:opacity-40 dark:text-rose-300">
                <ShieldExclamationIcon className="h-4 w-4" />
                Copy flagged ({flaggedGroups.length})
              </button>
            </div>
          </section>
        </div>

        {message && (
          <div className="rounded-socx-lg border border-socx-border-light bg-socx-cloud-soft/60 px-4 py-3 text-sm dark:border-socx-border-dark dark:bg-socx-panel/50">
            {message}
          </div>
        )}

        <section className="space-y-5">
          <div className="rounded-3xl border border-socx-border-light bg-gradient-to-br from-white via-white to-socx-cloud-soft/70 p-6 shadow-sm dark:border-socx-border-dark dark:from-socx-panel/60 dark:via-socx-panel/40 dark:to-socx-night-soft/60">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <p className="text-xs font-semibold uppercase tracking-[0.3em] text-socx-muted dark:text-socx-muted-dark">
                  Network results
                </p>
                <h2 className="text-xl font-semibold">
                  IP &amp; subnet intelligence matrix
                </h2>
              </div>
              <span className="text-xs text-socx-muted dark:text-socx-muted-dark">
                {groups.length} network{groups.length === 1 ? "" : "s"}
              </span>
            </div>
            <div className="mt-4 grid gap-3 text-sm sm:grid-cols-4">
              {[
                {
                  label: "Networks",
                  value: groups.length,
                  tone: "bg-socx-cloud-soft/70 dark:bg-socx-panel/70"
                },
                {
                  label: "Addresses",
                  value: targets.length,
                  tone: "bg-sky-500/20"
                },
                {
                  label: "Flagged",
                  value: flaggedGroups.length,
                  tone: flaggedGroups.length
                    ? "bg-amber-500/25"
                    : "bg-emerald-500/20"
                },
                {
                  label: "Non-public",
                  value: targets.length - counts.public,
                  tone: "bg-socx-cloud-soft/70 dark:bg-socx-panel/70"
                }
              ].map((item) => (
                <div
                  key={item.label}
                  className={`rounded-2xl px-4 py-3 text-center font-semibold ${item.tone}`}>
                  <p className="text-xs uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                    {item.label}
                  </p>
                  <p className="text-2xl">{item.value}</p>
                </div>
              ))}
            </div>
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <p className="text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                View
              </p>
              {(["all", "flagged"] as ResultFilter[]).map((filter) => (
                <button
                  key={filter}
                  type="button"
                  onClick={() => setResultFilter(filter)}
                  aria-pressed={resultFilter === filter}
                  className={`socx-chip ${resultFilter === filter ? "socx-chip-active" : "border-socx-border-light bg-white/90 dark:border-socx-border-dark dark:bg-socx-panel/40"}`}>
                  {filter === "all" ? "All" : "Flagged"} (
                  {filter === "all" ? groups.length : flaggedGroups.length})
                </button>
              ))}
            </div>
          </div>

          {groups.length === 0 ? (
            <p className="rounded-2xl border border-dashed border-socx-border-light bg-white/60 px-4 py-3 text-sm text-socx-muted dark:border-socx-border-dark dark:bg-socx-panel/40 dark:text-socx-muted-dark">
              Paste an IP address or CIDR block to calculate its network
              details.
            </p>
          ) : visibleGroups.length === 0 ? (
            <p className="rounded-2xl border border-dashed border-socx-border-light bg-white/60 px-4 py-3 text-sm text-socx-muted dark:border-socx-border-dark dark:bg-socx-panel/40 dark:text-socx-muted-dark">
              No flagged networks match this view.
            </p>
          ) : (
            <div className="grid gap-4 xl:grid-cols-2">
              {visibleGroups.map((group) => {
                const { info } = group
                const subnetPayload = subnetResults[info.cidr]
                const reportedAddresses = getSubnetReportedAddresses(
                  subnetPayload,
                  confidenceMinimum
                )
                const status = subnetStatus(
                  subnetPayload,
                  isLoading,
                  confidenceMinimum
                )
                const flaggedMembers = group.members.filter((ip) =>
                  isIpFlagged(ipResults[ip], confidenceMinimum)
                )
                return (
                  <article
                    key={info.cidr}
                    className={`rounded-3xl border bg-white/95 p-5 shadow-sm transition hover:shadow-lg dark:bg-socx-panel/60 ${groupIsFlagged(group) ? "border-amber-500/50 dark:border-amber-400/50" : "border-socx-border-light dark:border-socx-border-dark"}`}>
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded-full bg-sky-500/20 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-[0.15em] text-sky-900 dark:text-sky-100">
                            IPv{info.version}
                          </span>
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-[0.15em] ${info.isPublic ? "bg-emerald-500/20 text-emerald-900 dark:text-emerald-100" : "bg-slate-500/20 text-slate-900 dark:text-slate-100"}`}>
                            {info.isPublic ? "Public" : "Non-public"}
                          </span>
                        </div>
                        <h3 className="mt-1 break-all text-lg font-semibold">
                          {info.cidr}
                        </h3>
                        <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                          {info.scope} • {group.members.length} input member
                          {group.members.length === 1 ? "" : "s"}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => copyReport([group])}
                        className="inline-flex items-center gap-1 rounded-full border border-socx-border-light px-3 py-1 text-xs font-semibold text-socx-muted transition hover:border-socx-accent hover:text-socx-accent dark:border-socx-border-dark">
                        <ClipboardDocumentListIcon className="h-4 w-4" />
                        Copy all info
                      </button>
                    </div>
                    <div className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                      <InfoField
                        help="The original address or addresses supplied by the user that were grouped into this subnet."
                        label="Input IP"
                        value={group.members.join(", ")}
                      />
                      <InfoField
                        help="Legacy IPv4 class based on the first octet. Modern routing uses CIDR; IPv6 has no address classes."
                        label="Class"
                        value={info.ipClass}
                      />
                      <InfoField
                        help="The prefix is the number of network bits. Host bits are the remaining bits available for addresses inside the subnet."
                        label="Prefix / host bits"
                        value={`/${info.prefix} / ${info.hostBits}`}
                      />
                      <InfoField
                        help="The portion of the input address contained in the host bits after the network prefix is removed."
                        label="Host ID"
                        value={info.hostIdentifier}
                      />
                      <InfoField
                        help="A bit mask whose network bits are 1 and host bits are 0. IPv4 is shown in dotted decimal; IPv6 in expanded hexadecimal."
                        label="Subnet mask"
                        value={info.subnetMask}
                      />
                      <InfoField
                        help="The inverse of the IPv4 subnet mask. It is commonly used in ACLs to identify which address bits may vary."
                        label="Wildcard mask"
                        value={info.wildcardMask ?? "N/A (IPv6)"}
                      />
                      <InfoField
                        help="The final IPv4 address in the subnet, used to reach every host on the local network. IPv6 does not use broadcast addresses."
                        label="Broadcast"
                        value={info.broadcastAddress ?? "N/A (IPv6)"}
                      />
                      <InfoField
                        help="Every address contained in the subnet, from the network address through the final address."
                        label="Full range"
                        value={`${info.firstAddress} – ${info.lastAddress}`}
                      />
                      <InfoField
                        help="Addresses available to endpoints. Traditional IPv4 subnets exclude network and broadcast; /31, /32 and IPv6 follow their specific rules."
                        label="Usable range"
                        value={`${info.firstUsableAddress} – ${info.lastUsableAddress}`}
                      />
                      <InfoField
                        help="Total addresses in the subnet followed by addresses usable as hosts. Large IPv6 values are shown without rounding."
                        label="Total / usable"
                        value={`${formatBigInt(info.totalAddresses)} / ${formatBigInt(info.usableAddresses)}`}
                      />
                    </div>
                    <div className="mt-4 grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
                      <div className="rounded-2xl border border-socx-border-light bg-socx-cloud-soft/40 p-4 dark:border-socx-border-dark dark:bg-socx-panel/50">
                        <div className="flex items-center justify-between">
                          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                            AbuseIPDB subnet
                          </p>
                          <span
                            className={`rounded-full px-2.5 py-1 text-[10px] font-bold uppercase ${STATUS_TONE[status.tone]}`}>
                            {status.label}
                          </span>
                        </div>
                        {subnetResults[info.cidr]?.error ? (
                          <p className="mt-2 text-xs text-socx-muted dark:text-socx-muted-dark">
                            {subnetResults[info.cidr].error}
                          </p>
                        ) : getSubnetData(subnetResults[info.cidr]) ? (
                          <div className="mt-2 text-xs">
                            <div className="grid gap-1.5 sm:grid-cols-2">
                              <AbuseFact
                                label="Network"
                                value={
                                  getSubnetData(subnetResults[info.cidr])
                                    .networkAddress
                                }
                              />
                              <AbuseFact
                                label="Netmask"
                                value={
                                  getSubnetData(subnetResults[info.cidr])
                                    .netmask
                                }
                              />
                              <AbuseFact
                                label="Minimum address"
                                value={
                                  getSubnetData(subnetResults[info.cidr])
                                    .minAddress
                                }
                              />
                              <AbuseFact
                                label="Maximum address"
                                value={
                                  getSubnetData(subnetResults[info.cidr])
                                    .maxAddress
                                }
                              />
                              <AbuseFact
                                label="Possible hosts"
                                value={
                                  getSubnetData(subnetResults[info.cidr])
                                    .numPossibleHosts
                                }
                              />
                              <AbuseFact
                                label="Address space"
                                value={
                                  getSubnetData(subnetResults[info.cidr])
                                    .addressSpaceDesc
                                }
                              />
                            </div>
                            {reportedAddresses.length > 0 ? (
                              <div className="socx-scroll mt-2 max-h-48 space-y-1.5 overflow-y-auto">
                                {reportedAddresses.map((entry: any) => (
                                  <div
                                    key={entry.ipAddress}
                                    className="rounded-lg bg-amber-500/10 px-2 py-1.5">
                                    <div className="flex flex-wrap items-center justify-between gap-1">
                                      <span className="break-all font-mono font-semibold">
                                        {entry.ipAddress}
                                      </span>
                                      <span className="font-semibold">
                                        {entry.abuseConfidenceScore ?? 0}% score
                                      </span>
                                    </div>
                                    <p className="mt-0.5 text-[10px] text-socx-muted dark:text-socx-muted-dark">
                                      {entry.numReports ??
                                        entry.totalReports ??
                                        "?"}{" "}
                                      reports
                                      {entry.mostRecentReport
                                        ? ` • Last: ${formatAbuseDateTime(entry.mostRecentReport)}`
                                        : ""}
                                      {entry.countryCode
                                        ? ` • ${entry.countryCode}`
                                        : ""}
                                    </p>
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <p className="mt-2 text-xs text-socx-muted dark:text-socx-muted-dark">
                                No reported addresses in this block.
                              </p>
                            )}
                            {subnetResults[info.cidr]?.ipDetails?.data && (
                              <details className="mt-2 rounded-lg border border-dashed border-socx-border-light px-2 py-1.5 dark:border-socx-border-dark">
                                <summary className="cursor-pointer text-[11px] font-semibold">
                                  Representative IP details
                                </summary>
                                <AbuseDetails
                                  data={subnetResults[info.cidr].ipDetails.data}
                                />
                              </details>
                            )}
                          </div>
                        ) : (
                          <p className="mt-2 text-xs text-socx-muted dark:text-socx-muted-dark">
                            Run the analysis to inspect reported addresses in
                            this block.
                          </p>
                        )}
                      </div>
                      <div className="rounded-2xl border border-dashed border-socx-border-light p-4 dark:border-socx-border-dark">
                        <p className="text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                          Input IP verdicts
                        </p>
                        <div className="mt-2 space-y-1">
                          {group.members.map((ip) => {
                            const payload = ipResults[ip]
                            const data = getIpData(payload)
                            const flagged = isIpFlagged(
                              payload,
                              confidenceMinimum
                            )
                            const enrichmentFlagged = [
                              ...getIpapiFacts(payload?.Ipapi),
                              ...getIpinfoFacts(payload?.IPinfo)
                            ].some((fact) => fact.signal)
                            const hasEnrichment = Boolean(
                              (payload?.Ipapi && !payload.Ipapi.error) ||
                              (payload?.IPinfo && !payload.IPinfo.error)
                            )
                            return (
                              <div
                                key={ip}
                                className="rounded-lg bg-socx-cloud-soft/70 px-2 py-1 text-xs dark:bg-socx-panel/70">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="break-all font-mono">
                                    {ip}
                                  </span>
                                  <span
                                    className={`shrink-0 rounded-full px-2 py-0.5 font-semibold ${payload?.error && !hasEnrichment ? (payload.skipped ? STATUS_TONE.neutral : STATUS_TONE.error) : flagged ? STATUS_TONE.flagged : data || hasEnrichment ? STATUS_TONE.clean : STATUS_TONE.neutral}`}>
                                    {payload?.error
                                      ? payload.skipped
                                        ? "Not checked"
                                        : hasEnrichment
                                          ? "Enriched"
                                          : "Error"
                                      : flagged
                                        ? enrichmentFlagged &&
                                          !(
                                            Number(data?.abuseConfidenceScore) >
                                            0
                                          )
                                          ? "Signal detected"
                                          : data
                                            ? `${Number(data.abuseConfidenceScore) || 0}% flagged`
                                            : "Signal detected"
                                        : data
                                          ? "Clean"
                                          : "Pending"}
                                  </span>
                                </div>
                                {payload?.error && (
                                  <p className="mt-1 text-[11px] text-socx-muted dark:text-socx-muted-dark">
                                    {payload.error}
                                  </p>
                                )}
                                {data && (
                                  <details className="mt-1">
                                    <summary className="cursor-pointer text-[11px] font-semibold text-socx-muted hover:text-socx-accent dark:text-socx-muted-dark">
                                      Show AbuseIPDB details
                                    </summary>
                                    <AbuseDetails data={data} />
                                  </details>
                                )}
                                {payload?.Ipapi && (
                                  <details className="mt-1">
                                    <summary className="cursor-pointer text-[11px] font-semibold text-socx-muted hover:text-socx-accent dark:text-socx-muted-dark">
                                      Show IP-API details
                                    </summary>
                                    <EnrichmentDetails
                                      payload={payload.Ipapi}
                                      provider="IP-API"
                                    />
                                  </details>
                                )}
                                {payload?.IPinfo && (
                                  <details className="mt-1">
                                    <summary className="cursor-pointer text-[11px] font-semibold text-socx-muted hover:text-socx-accent dark:text-socx-muted-dark">
                                      Show IPinfo details
                                    </summary>
                                    <EnrichmentDetails
                                      payload={payload.IPinfo}
                                      provider="IPinfo"
                                    />
                                  </details>
                                )}
                              </div>
                            )
                          })}
                        </div>
                        {flaggedMembers.length > 0 && (
                          <button
                            type="button"
                            onClick={() => copyReport([group], true)}
                            className="mt-3 inline-flex items-center gap-1 text-xs font-semibold text-rose-700 hover:text-rose-500 dark:text-rose-300">
                            <ShieldExclamationIcon className="h-4 w-4" />
                            Copy flagged in this subnet
                          </button>
                        )}
                      </div>
                    </div>
                    <details className="mt-4 rounded-2xl border border-dashed border-socx-border-light px-4 py-3 text-xs dark:border-socx-border-dark">
                      <summary className="cursor-pointer font-semibold text-socx-muted dark:text-socx-muted-dark">
                        Advanced representations
                      </summary>
                      <div className="mt-3 grid gap-2">
                        <InfoField
                          help="The numeric input address represented as one hexadecimal integer."
                          label="Hex address"
                          value={info.hexadecimalAddress}
                        />
                        {info.expandedAddress && (
                          <InfoField
                            help="The canonical IPv6 address with all eight groups shown and each group padded to four hexadecimal digits."
                            label="Expanded IPv6"
                            value={info.expandedAddress}
                          />
                        )}
                        {info.binaryAddress && (
                          <InfoField
                            help="The IPv4 input address represented as 32 bits, grouped by octet."
                            label="Binary IP"
                            value={info.binaryAddress}
                          />
                        )}
                        {info.binaryMask && (
                          <InfoField
                            help="The IPv4 subnet mask represented as 32 bits, where 1 marks network bits and 0 marks host bits."
                            label="Binary mask"
                            value={info.binaryMask}
                          />
                        )}
                      </div>
                    </details>
                  </article>
                )
              })}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}

export default SubnetToolkit

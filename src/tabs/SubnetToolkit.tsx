import {
  ArrowDownTrayIcon,
  ArrowPathIcon,
  ClipboardDocumentListIcon,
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
  type IPNetworkInfo
} from "../utility/ipCalculator"
import { ensureIsDarkMode, persistIsDarkMode } from "../utility/theme"
import { formatAbuseIPDBData, formatSubnetAbuseData } from "../utility/utils"

type NetworkGroup = {
  info: IPNetworkInfo
  members: string[]
  hasExplicitPrefix: boolean
}

type AbusePayload = {
  data?: any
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

const isIpFlagged = (
  payload: AbusePayload | undefined,
  confidenceMinimum: number
): boolean => {
  const data = getIpData(payload)
  if (!data) return false
  const score = Number(data.abuseConfidenceScore) || 0
  const reports = Number(data.totalReports) || 0
  return confidenceMinimum > 0
    ? score >= confidenceMinimum
    : score > 0 || reports > 0
}

const isSubnetFlagged = (payload: AbusePayload | undefined): boolean =>
  Array.isArray(getSubnetData(payload)?.reportedAddress) &&
  getSubnetData(payload).reportedAddress.length > 0

const subnetStatus = (
  payload: AbusePayload | undefined,
  isLoading: boolean
) => {
  if (payload?.error) {
    return payload.skipped
      ? { label: "Not checked", tone: "neutral" }
      : { label: "Error", tone: "error" }
  }
  const count = getSubnetData(payload)?.reportedAddress?.length
  if (typeof count === "number") {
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
  label,
  value
}: {
  label: string
  value: React.ReactNode
}) => (
  <div className="min-w-0 rounded-xl border border-dashed border-socx-border-light px-3 py-2 dark:border-socx-border-dark">
    <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-socx-muted dark:text-socx-muted-dark">
      {label}
    </p>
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

  const groupIsFlagged = useCallback(
    (group: NetworkGroup) =>
      isSubnetFlagged(subnetResults[group.info.cidr]) ||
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
    setMessage("AbuseIPDB analysis in progress…")
    try {
      const response = await sendToBackground<
        {
          subnets: string[]
          ips: string[]
          maxAgeInDays: number
          confidenceMinimum?: number
          allowLargerSubnets?: boolean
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
          confidenceMinimum:
            confidenceMinimum > 0 ? confidenceMinimum : undefined,
          allowLargerSubnets: hasPaidAbusePlan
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
        const checked = payloads.filter((payload) => payload.data).length
        const skipped = payloads.filter((payload) => payload.skipped).length
        const failed = payloads.filter(
          (payload) => payload.error && !payload.skipped
        ).length
        setMessage(
          `AbuseIPDB analysis completed: ${checked} checked, ${skipped} skipped, ${failed} failed.`
        )
      }
      await refreshCounter()
    } catch (error) {
      console.error("Subnet workspace check failed:", error)
      if (version === requestVersion.current) {
        setMessage("Unable to complete the AbuseIPDB analysis.")
      }
    } finally {
      if (version === requestVersion.current) setIsLoading(false)
    }
  }

  const formatIpAbuse = (ip: string): string => {
    const payload = ipResults[ip]
    if (!payload) return ""
    if (payload.error) return `## ${ip} — AbuseIPDB\nStatus: ${payload.error}`
    const formatted = formatAbuseIPDBData(payload.data)
    return formatted
      ? `## ${ip} — AbuseIPDB\n${formatted.replace(/^AbuseIPDB\r?\n/, "")}`
      : ""
  }

  const formatGroup = (group: NetworkGroup, flaggedOnly = false): string => {
    const sections = [formatIPNetworkInfo(group.info, group.members)]
    const subnetPayload = subnetResults[group.info.cidr]
    if (!flaggedOnly || isSubnetFlagged(subnetPayload)) {
      if (subnetPayload?.error) {
        sections.push(`AbuseIPDB subnet status: ${subnetPayload.error}`)
      } else {
        const formatted = formatSubnetAbuseData(subnetPayload?.data)
        if (formatted) sections.push(formatted)
      }
    }
    for (const ip of group.members) {
      if (!flaggedOnly || isIpFlagged(ipResults[ip], confidenceMinimum)) {
        const formatted = formatIpAbuse(ip)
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
            triage them with AbuseIPDB.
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
                  <p className="text-sm font-semibold">AbuseIPDB analysis</p>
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
              </label>
            </div>
            <button
              type="button"
              onClick={runAbuseCheck}
              disabled={isLoading || groups.length === 0}
              className="flex w-full items-center justify-center gap-2 rounded-full bg-socx-accent px-4 py-3 text-sm font-semibold text-socx-ink transition hover:bg-socx-accent-strong disabled:cursor-not-allowed disabled:opacity-40">
              <PlayCircleIcon className="h-5 w-5" />
              {isLoading ? "Checking AbuseIPDB…" : "Run AbuseIPDB analysis"}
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
                const status = subnetStatus(subnetResults[info.cidr], isLoading)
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
                        label="Input IP"
                        value={group.members.join(", ")}
                      />
                      <InfoField label="Class" value={info.ipClass} />
                      <InfoField
                        label="Prefix / host bits"
                        value={`/${info.prefix} / ${info.hostBits}`}
                      />
                      <InfoField label="Host ID" value={info.hostIdentifier} />
                      <InfoField label="Subnet mask" value={info.subnetMask} />
                      <InfoField
                        label="Wildcard mask"
                        value={info.wildcardMask ?? "N/A (IPv6)"}
                      />
                      <InfoField
                        label="Broadcast"
                        value={info.broadcastAddress ?? "N/A (IPv6)"}
                      />
                      <InfoField
                        label="Full range"
                        value={`${info.firstAddress} – ${info.lastAddress}`}
                      />
                      <InfoField
                        label="Usable range"
                        value={`${info.firstUsableAddress} – ${info.lastUsableAddress}`}
                      />
                      <InfoField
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
                        ) : getSubnetData(subnetResults[info.cidr])
                            ?.reportedAddress?.length > 0 ? (
                          <div className="socx-scroll mt-2 max-h-32 space-y-1 overflow-y-auto text-xs">
                            {getSubnetData(
                              subnetResults[info.cidr]
                            ).reportedAddress.map((entry: any) => (
                              <p
                                key={entry.ipAddress}
                                className="rounded-lg bg-amber-500/10 px-2 py-1 font-mono">
                                {entry.ipAddress} • {entry.numReports ?? "?"}{" "}
                                reports
                              </p>
                            ))}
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
                            return (
                              <div
                                key={ip}
                                className="rounded-lg bg-socx-cloud-soft/70 px-2 py-1 text-xs dark:bg-socx-panel/70">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="break-all font-mono">
                                    {ip}
                                  </span>
                                  <span
                                    className={`shrink-0 rounded-full px-2 py-0.5 font-semibold ${payload?.error ? (payload.skipped ? STATUS_TONE.neutral : STATUS_TONE.error) : flagged ? STATUS_TONE.flagged : data ? STATUS_TONE.clean : STATUS_TONE.neutral}`}>
                                    {payload?.error
                                      ? payload.skipped
                                        ? "Not checked"
                                        : "Error"
                                      : flagged
                                        ? `${Number(data?.abuseConfidenceScore) || 0}% flagged`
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
                          label="Hex address"
                          value={info.hexadecimalAddress}
                        />
                        {info.expandedAddress && (
                          <InfoField
                            label="Expanded IPv6"
                            value={info.expandedAddress}
                          />
                        )}
                        {info.binaryAddress && (
                          <InfoField
                            label="Binary IP"
                            value={info.binaryAddress}
                          />
                        )}
                        {info.binaryMask && (
                          <InfoField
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

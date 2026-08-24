import { ArrowDownTrayIcon, ArrowUpTrayIcon } from "@heroicons/react/24/outline"
import { CheckCircleIcon } from "@heroicons/react/24/solid"
import React, { useState } from "react"
import {
  MdAddCircle,
  MdDarkMode,
  MdDelete,
  MdLightMode,
  MdOutlineKey,
  MdShield,
  MdVisibility,
  MdVisibilityOff
} from "react-icons/md"

import {
  API_CACHE_TTL_OPTIONS,
  formatApiCacheTtl
} from "../utility/apiCacheConfig"
import {
  supportedIOCTypes,
  type CustomService,
  type IOCType
} from "../utility/iocTypes"
import { servicesConfig } from "../utility/servicesConfig"
import QueryPackSettings from "./QueryPackSettings"
import ShortcutSettings from "./ShortcutSettings"

interface OptionsUIProps {
  isDarkMode: boolean
  virusTotalApiKey: string
  abuseIPDBApiKey: string
  nvdApiKey: string
  ipapiApiKey: string
  ipinfoApiKey: string
  proxyCheckApiKey: string
  abuseIPDBPaidPlan: boolean
  ipapiEnabled: boolean
  ipinfoEnabled: boolean
  proxyCheckEnabled: boolean
  floatingButtonsEnabled: boolean
  servicePageCopyButtonsEnabled: boolean
  clipboardSanitizationEnabled: boolean
  tabGroupingEnabled: boolean
  apiCacheTtlMinutes: number
  selectedServices: { [key: string]: string[] }
  customServices: CustomService[]
  onDarkModeToggle: () => void
  onServiceChange: (type: string, service: string) => void
  onVirusTotalApiKeyChange: (val: string) => void
  onAbuseIPDBApiKeyChange: (val: string) => void
  onNvdApiKeyChange: (val: string) => void
  onIpapiApiKeyChange: (val: string) => void
  onIpinfoApiKeyChange: (val: string) => void
  onProxyCheckApiKeyChange: (val: string) => void
  onAbuseIPDBPaidPlanChange: (value: boolean) => void
  onIpapiToggle: (value: boolean) => void
  onIpinfoToggle: (value: boolean) => void
  onProxyCheckToggle: (value: boolean) => void
  onFloatingButtonsToggle: (value: boolean) => void
  onServicePageCopyButtonsToggle: (value: boolean) => void
  onClipboardSanitizationToggle: (value: boolean) => void
  onTabGroupingToggle: (value: boolean) => void
  queryPaletteEnabled: boolean
  queryMenuEnabled: boolean
  queryPaletteScope: "matched" | "all"
  onQueryPaletteToggle: (value: boolean) => void
  onQueryMenuToggle: (value: boolean) => void
  onQueryPaletteScopeChange: (value: "matched" | "all") => void
  onApiCacheTtlChange: (minutes: number) => void
  onClearApiCache: () => void
  isClearingApiCache: boolean
  apiCacheStatus: string
  onTestKeys: () => void
  onAddCustomService: (s: CustomService) => void
  onRemoveCustomService: (index: number) => void
  dailyCounters: {
    vt: number
    abuse: number
    nvd: number
    ipapi: number
    ipinfo: number
    proxy: number
  }
  onExportSettings: () => void
  onImportSettings: (file: File) => void
  settingsBackupStatus: string
  isImportingSettings: boolean
}

const cardClass =
  "rounded-socx-lg border border-socx-border-light bg-white/90 p-6 shadow-sm dark:border-socx-border-dark dark:bg-socx-night-soft/80"
const labelClass =
  "text-xs font-semibold uppercase tracking-[0.3em] text-socx-muted dark:text-socx-muted-dark"
const inputClass =
  "w-full rounded-lg border border-socx-border-light bg-white/85 px-4 py-2.5 text-sm text-socx-ink outline-none transition focus:border-socx-accent focus:ring-2 focus:ring-socx-accent/40 dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white"
const chipBase =
  "socx-chip border-socx-border-light bg-socx-cloud-soft/70 text-socx-ink hover:border-socx-accent dark:border-socx-border-dark dark:bg-socx-panel/40 dark:text-white"
const chipActive = "socx-chip-active"

const OptionsUI: React.FC<OptionsUIProps> = ({
  isDarkMode,
  virusTotalApiKey,
  abuseIPDBApiKey,
  nvdApiKey,
  ipapiApiKey,
  ipinfoApiKey,
  proxyCheckApiKey,
  abuseIPDBPaidPlan,
  ipapiEnabled,
  ipinfoEnabled,
  proxyCheckEnabled,
  floatingButtonsEnabled,
  servicePageCopyButtonsEnabled,
  clipboardSanitizationEnabled,
  tabGroupingEnabled,
  apiCacheTtlMinutes,
  selectedServices,
  customServices,
  onDarkModeToggle,
  onServiceChange,
  onVirusTotalApiKeyChange,
  onAbuseIPDBApiKeyChange,
  onNvdApiKeyChange,
  onIpapiApiKeyChange,
  onIpinfoApiKeyChange,
  onProxyCheckApiKeyChange,
  onAbuseIPDBPaidPlanChange,
  onIpapiToggle,
  onIpinfoToggle,
  onProxyCheckToggle,
  onFloatingButtonsToggle,
  onServicePageCopyButtonsToggle,
  onClipboardSanitizationToggle,
  onTabGroupingToggle,
  queryPaletteEnabled,
  queryMenuEnabled,
  queryPaletteScope,
  onQueryPaletteToggle,
  onQueryMenuToggle,
  onQueryPaletteScopeChange,
  onApiCacheTtlChange,
  onClearApiCache,
  isClearingApiCache,
  apiCacheStatus,
  onTestKeys,
  onAddCustomService,
  onRemoveCustomService,
  dailyCounters,
  onExportSettings,
  onImportSettings,
  settingsBackupStatus,
  isImportingSettings
}) => {
  const [showKeys, setShowKeys] = useState(false)
  const [newType, setNewType] = useState<IOCType>("IP")
  const [newName, setNewName] = useState("")
  const [newURL, setNewURL] = useState("")

  const inputType = showKeys ? "text" : "password"

  const handleIpapiToggle = () => {
    onIpapiToggle(!ipapiEnabled)
  }

  const handleIpinfoToggle = () => {
    const next = !ipinfoEnabled
    if (next && !ipinfoApiKey.trim()) {
      alert("Enter an IPinfo API token first.")
      return
    }
    onIpinfoToggle(next)
  }

  const handleProxyToggle = () => {
    const next = !proxyCheckEnabled
    if (next) {
      if (!proxyCheckApiKey) {
        alert("Enter a ProxyCheck API key first.")
        return
      }
    }
    onProxyCheckToggle(next)
  }

  const apiFields = [
    {
      id: "vt",
      label: "VirusTotal",
      value: virusTotalApiKey,
      placeholder: "Enter your VirusTotal API key",
      onChange: onVirusTotalApiKeyChange,
      counter: dailyCounters.vt,
      tone: "info"
    },
    {
      id: "abuse",
      label: "AbuseIPDB",
      value: abuseIPDBApiKey,
      placeholder: "Enter your AbuseIPDB API key",
      onChange: onAbuseIPDBApiKeyChange,
      counter: dailyCounters.abuse,
      tone: "danger"
    },
    {
      id: "nvd",
      label: "NVD (optional key)",
      value: nvdApiKey,
      placeholder: "Optional NVD API key",
      onChange: onNvdApiKeyChange,
      counter: dailyCounters.nvd,
      tone: "success"
    },
    {
      id: "ipapi",
      label: "IP-API / ipapi.is (optional key)",
      value: ipapiApiKey,
      placeholder: "Optional IP-API key for full data and higher quota",
      onChange: onIpapiApiKeyChange,
      counter: dailyCounters.ipapi,
      tone: "info"
    },
    {
      id: "ipinfo",
      label: "IPinfo",
      value: ipinfoApiKey,
      placeholder: "Enter your IPinfo API token",
      onChange: onIpinfoApiKeyChange,
      counter: dailyCounters.ipinfo,
      tone: "info"
    },
    {
      id: "proxy",
      label: "ProxyCheck.io",
      value: proxyCheckApiKey,
      placeholder: "Enter your ProxyCheck API key",
      onChange: onProxyCheckApiKeyChange,
      counter: dailyCounters.proxy,
      tone: "secondary"
    }
  ]

  const enrichments = [
    {
      id: "ipapi",
      label: "Enable IP-API enrichment",
      helper:
        "Enabled by default in IP & Subnet Intelligence. Bulk enables it by default only with a key, and floating lookups require one.",
      enabled: ipapiEnabled,
      onToggle: handleIpapiToggle,
      disabled: false
    },
    {
      id: "ipinfo",
      label: "Enable IPinfo enrichment",
      helper: "Adds geolocation, ASN and plan-dependent privacy signals.",
      enabled: ipinfoEnabled,
      onToggle: handleIpinfoToggle,
      disabled: !ipinfoApiKey.trim() && !ipinfoEnabled
    },
    {
      id: "proxycheck",
      label: "Enable ProxyCheck enrichment",
      helper: "Requires an active ProxyCheck API key.",
      enabled: proxyCheckEnabled,
      onToggle: handleProxyToggle,
      disabled: !proxyCheckApiKey && !proxyCheckEnabled
    }
  ]

  const interfacePreferences = [
    {
      id: "floatingButtons",
      label: "Show selection buttons",
      helper: "Displays quick actions next to selected IOC text.",
      enabled: floatingButtonsEnabled,
      onToggle: () => onFloatingButtonsToggle(!floatingButtonsEnabled),
      disabled: false
    },
    {
      id: "servicePageCopyButtons",
      label: "Show IOC page copy buttons",
      helper:
        "Displays the SOCx formatted-copy control on supported IOC service pages.",
      enabled: servicePageCopyButtonsEnabled,
      onToggle: () =>
        onServicePageCopyButtonsToggle(!servicePageCopyButtonsEnabled),
      disabled: false
    },
    {
      id: "clipboardSanitization",
      label: "Sanitize copied intelligence",
      helper:
        "Defangs indicators copied from VirusTotal, AbuseIPDB, NVD and supported IOC service pages (recommended).",
      enabled: clipboardSanitizationEnabled,
      onToggle: () =>
        onClipboardSanitizationToggle(!clipboardSanitizationEnabled),
      disabled: false
    },
    {
      id: "tabGrouping",
      label: "Group Magic IOC tabs",
      helper:
        "Collects the lookup tabs of one indicator in a labelled tab group. Not available on Firefox.",
      enabled: tabGroupingEnabled,
      onToggle: () => onTabGroupingToggle(!tabGroupingEnabled),
      disabled: false
    }
  ]

  const handleAddService = () => {
    if (!newName.trim() || !newURL.includes("{ioc}")) {
      alert("Enter a valid name and a URL containing {ioc}")
      return
    }
    onAddCustomService({
      type: newType,
      name: newName.trim(),
      url: newURL.trim()
    })
    setNewName("")
    setNewURL("")
  }

  return (
    <div className="min-h-screen bg-socx-cloud px-4 py-8 text-socx-ink dark:bg-socx-night dark:text-white">
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-6">
        <header className="flex flex-col gap-4 rounded-socx-lg border border-socx-border-light bg-white/80 p-5 dark:border-socx-border-dark dark:bg-socx-night-soft/70 md:flex-row md:items-center md:justify-between">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.4em] text-socx-muted dark:text-socx-muted-dark">
              SOCx Control Room
            </p>
            <h1 className="mt-2 text-2xl font-semibold">Extension Settings</h1>
            <p className="text-sm text-socx-muted dark:text-socx-muted-dark">
              Manage API keys, enrichment engines and custom lookups used across
              the extension.
            </p>
          </div>
          <button
            type="button"
            onClick={onDarkModeToggle}
            className="inline-flex items-center gap-2 rounded-full border border-socx-border-light px-5 py-3 text-sm font-semibold text-socx-ink transition hover:border-socx-accent focus-visible:outline-none focus-visible:shadow-socx-focus dark:border-socx-border-dark dark:text-white">
            {isDarkMode ? (
              <>
                <MdLightMode /> Light mode
              </>
            ) : (
              <>
                <MdDarkMode /> Dark mode
              </>
            )}
          </button>
        </header>

        <section className={`grid gap-4 md:grid-cols-2 ${cardClass}`}>
          {apiFields.map(
            ({ id, label, value, placeholder, onChange, counter }) => (
              <div key={id} className="space-y-2">
                <div className="flex items-center justify-between">
                  <p className="text-sm font-medium">{label}</p>
                  <span className="inline-flex items-center rounded-full bg-socx-cloud-soft px-2 py-1 text-[11px] font-semibold uppercase tracking-[0.2em] text-socx-muted dark:bg-socx-panel/60 dark:text-socx-muted-dark">
                    Today: {counter}
                  </span>
                </div>
                <div className="relative">
                  <input
                    type={inputType}
                    value={value}
                    onChange={(event) => onChange(event.target.value)}
                    placeholder={placeholder}
                    className={inputClass}
                  />
                  <button
                    type="button"
                    onClick={() => setShowKeys((prev) => !prev)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 rounded-full p-1.5 text-socx-muted transition hover:text-socx-accent"
                    aria-label="Toggle key visibility">
                    {showKeys ? <MdVisibilityOff /> : <MdVisibility />}
                  </button>
                </div>
                {id === "abuse" && (
                  <div className="rounded-xl border border-socx-border-light bg-socx-cloud-soft/45 px-3 py-2.5 dark:border-socx-border-dark dark:bg-socx-panel/35">
                    <div className="flex items-center justify-between gap-3">
                      <div>
                        <p className="text-xs font-semibold">
                          AbuseIPDB API plan
                        </p>
                        <p className="mt-0.5 text-[11px] text-socx-muted dark:text-socx-muted-dark">
                          Free checks IPv4 /24–/32 and IPv6 /64–/128. Paid mode
                          sends larger blocks for API-side validation.
                        </p>
                      </div>
                      <div className="flex shrink-0 items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.12em]">
                        <span
                          className={
                            abuseIPDBPaidPlan
                              ? "text-socx-muted dark:text-socx-muted-dark"
                              : "text-socx-accent-strong"
                          }>
                          Free
                        </span>
                        <button
                          type="button"
                          role="switch"
                          aria-label="Use paid AbuseIPDB plan"
                          aria-checked={abuseIPDBPaidPlan}
                          onClick={() =>
                            onAbuseIPDBPaidPlanChange(!abuseIPDBPaidPlan)
                          }
                          className={`relative inline-flex h-7 w-12 items-center rounded-full border transition ${
                            abuseIPDBPaidPlan
                              ? "border-socx-accent bg-socx-accent/90"
                              : "border-socx-border-light bg-white dark:border-socx-border-dark dark:bg-socx-panel"
                          }`}>
                          <span
                            className={`inline-block h-5 w-5 rounded-full bg-white shadow transition ${
                              abuseIPDBPaidPlan
                                ? "translate-x-5"
                                : "translate-x-1"
                            }`}
                          />
                        </button>
                        <span
                          className={
                            abuseIPDBPaidPlan
                              ? "text-socx-accent-strong"
                              : "text-socx-muted dark:text-socx-muted-dark"
                          }>
                          Paid
                        </span>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )
          )}
          <div className="md:col-span-2">
            <button
              type="button"
              onClick={onTestKeys}
              className="flex w-full items-center justify-center gap-2 rounded-full border border-socx-border-light bg-white/70 px-4 py-3 text-sm font-semibold text-socx-ink transition hover:border-socx-accent hover:text-socx-accent focus-visible:outline-none focus-visible:shadow-socx-focus dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white">
              <MdOutlineKey />
              Test API keys
            </button>
          </div>
          <div className="md:col-span-2 rounded-xl border border-teal-500/30 bg-teal-500/5 px-4 py-3 text-xs text-socx-muted dark:text-socx-muted-dark">
            <p className="font-semibold text-socx-ink dark:text-white">
              NVD data notice
            </p>
            <p className="mt-1">
              This product uses data from the NVD API but is not endorsed or
              certified by the NVD. The NVD key is optional and only increases
              the available request rate.
            </p>
          </div>
          <div className="md:col-span-2 space-y-3">
            <p className={labelClass}>Enrichments</p>
            <div className="grid gap-3 md:grid-cols-2">
              {enrichments.map(
                ({ id, label, helper, enabled, onToggle, disabled }) => (
                  <div
                    key={id}
                    className="flex items-center justify-between rounded-xl border border-socx-border-light bg-white/80 px-4 py-3 dark:border-socx-border-dark dark:bg-socx-panel/50">
                    <div>
                      <p className="text-sm font-semibold">{label}</p>
                      <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                        {helper}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={enabled}
                      disabled={disabled}
                      onClick={onToggle}
                      className={`relative inline-flex h-7 w-12 items-center rounded-full border transition ${
                        enabled
                          ? "border-socx-accent bg-socx-accent/90"
                          : "border-socx-border-light bg-white dark:border-socx-border-dark dark:bg-socx-panel"
                      } ${disabled ? "opacity-40 cursor-not-allowed" : ""}`}>
                      <span
                        className={`inline-block h-5 w-5 rounded-full bg-white shadow transition ${
                          enabled ? "translate-x-5" : "translate-x-1"
                        }`}
                      />
                    </button>
                  </div>
                )
              )}
            </div>
          </div>
          <div className="md:col-span-2 space-y-3">
            <p className={labelClass}>Quick actions</p>
            <div className="grid gap-3 md:grid-cols-2">
              {interfacePreferences.map(
                ({ id, label, helper, enabled, onToggle, disabled }) => (
                  <div
                    key={id}
                    className="flex items-center justify-between rounded-xl border border-socx-border-light bg-white/80 px-4 py-3 dark:border-socx-border-dark dark:bg-socx-panel/50">
                    <div>
                      <p className="text-sm font-semibold">{label}</p>
                      <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                        {helper}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={enabled}
                      disabled={disabled}
                      onClick={onToggle}
                      className={`relative inline-flex h-7 w-12 items-center rounded-full border transition ${
                        enabled
                          ? "border-socx-accent bg-socx-accent/90"
                          : "border-socx-border-light bg-white dark:border-socx-border-dark dark:bg-socx-panel"
                      } ${disabled ? "opacity-40 cursor-not-allowed" : ""}`}>
                      <span
                        className={`inline-block h-5 w-5 rounded-full bg-white shadow transition ${
                          enabled ? "translate-x-5" : "translate-x-1"
                        }`}
                      />
                    </button>
                  </div>
                )
              )}
            </div>
          </div>
          <div className="md:col-span-2 space-y-3">
            <p className={labelClass}>API response cache</p>
            <div className="flex flex-col gap-3 rounded-xl border border-socx-border-light bg-white/80 px-4 py-3 dark:border-socx-border-dark dark:bg-socx-panel/50 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="text-sm font-semibold">Lookup cache lifetime</p>
                <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                  Successful provider responses are reused for{" "}
                  {formatApiCacheTtl(apiCacheTtlMinutes)}, saving daily quota
                  while an indicator is investigated.
                </p>
                {apiCacheStatus && (
                  <p
                    className="mt-1 text-xs text-socx-muted dark:text-socx-muted-dark"
                    aria-live="polite">
                    {apiCacheStatus}
                  </p>
                )}
              </div>
              <div className="flex flex-shrink-0 items-center gap-2">
                <select
                  value={apiCacheTtlMinutes}
                  onChange={(event) =>
                    onApiCacheTtlChange(Number(event.target.value))
                  }
                  aria-label="Lookup cache lifetime"
                  className="rounded-lg border border-socx-border-light bg-white/85 px-3 py-2 text-sm text-socx-ink outline-none transition focus:border-socx-accent focus:ring-2 focus:ring-socx-accent/40 dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white">
                  {API_CACHE_TTL_OPTIONS.map((option) => (
                    <option key={option.minutes} value={option.minutes}>
                      {option.label}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={onClearApiCache}
                  disabled={isClearingApiCache}
                  className="inline-flex items-center justify-center gap-2 rounded-full border border-socx-border-light px-4 py-2 text-sm font-semibold text-socx-ink transition hover:border-socx-danger hover:text-socx-danger disabled:cursor-not-allowed disabled:opacity-50 dark:border-socx-border-dark dark:text-white">
                  <MdDelete />
                  {isClearingApiCache ? "Clearing..." : "Clear cache"}
                </button>
              </div>
            </div>
          </div>
        </section>

        <section className={`${cardClass} space-y-4`}>
          <div>
            <p className={labelClass}>Settings backup</p>
            <h2 className="text-xl font-semibold">Export or restore SOCx</h2>
            <p className="mt-1 text-sm text-socx-muted dark:text-socx-muted-dark">
              Saves all SOCx configuration, including API keys, private source
              tokens, lookup preferences, custom services and query packs.
              Runtime inputs, IOC history and response caches are excluded.
            </p>
          </div>
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-xs text-socx-muted dark:text-socx-muted-dark">
            The JSON backup contains secrets in plain text. Store it securely
            and share it only with people who may use those credentials.
            Browser-owned keyboard shortcut assignments are not included.
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={onExportSettings}
              className="inline-flex items-center justify-center gap-2 rounded-full border border-socx-border-light px-4 py-2 text-sm font-semibold text-socx-ink transition hover:border-socx-accent hover:text-socx-accent dark:border-socx-border-dark dark:text-white">
              <ArrowDownTrayIcon className="h-4 w-4" />
              Export settings
            </button>
            <label
              className={`inline-flex items-center justify-center gap-2 rounded-full border border-socx-border-light px-4 py-2 text-sm font-semibold text-socx-ink transition dark:border-socx-border-dark dark:text-white ${
                isImportingSettings
                  ? "cursor-not-allowed opacity-50"
                  : "cursor-pointer hover:border-socx-accent hover:text-socx-accent"
              }`}>
              <ArrowUpTrayIcon className="h-4 w-4" />
              {isImportingSettings ? "Importing..." : "Import settings"}
              <input
                type="file"
                accept="application/json,.json"
                disabled={isImportingSettings}
                className="sr-only"
                onChange={(event) => {
                  const file = event.target.files?.[0]
                  if (file) onImportSettings(file)
                  event.target.value = ""
                }}
              />
            </label>
          </div>
          {settingsBackupStatus && (
            <p
              className="text-xs text-socx-muted dark:text-socx-muted-dark"
              aria-live="polite">
              {settingsBackupStatus}
            </p>
          )}
        </section>

        <section className={cardClass}>
          <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
            <div>
              <p className={labelClass}>Lookup grid</p>
              <h2 className="text-xl font-semibold">
                Enabled services per IOC type
              </h2>
            </div>
            <div className="flex items-center gap-2 text-xs text-socx-muted dark:text-socx-muted-dark">
              <MdShield />
              Auto-launch matrix used in Magic IOC & Bulk tools.
            </div>
          </div>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            {Object.entries(servicesConfig.availableServices).map(
              ([type, services]) => (
                <div
                  key={type}
                  className="rounded-2xl border border-socx-border-light p-4 dark:border-socx-border-dark">
                  <div className="flex items-center justify-between">
                    <p className="text-sm font-semibold">{type}</p>
                    <span className="text-xs text-socx-muted dark:text-socx-muted-dark">
                      {selectedServices[type]?.length ?? 0}/{services.length}{" "}
                      active
                    </span>
                  </div>
                  <div className="mt-3 flex flex-wrap gap-2">
                    {services.map((service) => {
                      const checked = selectedServices[type]?.includes(service)
                      return (
                        <button
                          type="button"
                          key={`${type}-${service}`}
                          onClick={() => onServiceChange(type, service)}
                          className={`flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-semibold transition ${
                            checked
                              ? "border-socx-accent bg-socx-accent text-socx-ink shadow-socx-focus"
                              : "border-socx-border-light bg-white/80 text-socx-ink hover:border-socx-accent dark:border-socx-border-dark dark:bg-socx-panel/40 dark:text-white"
                          }`}
                          aria-pressed={checked}>
                          <span>{service}</span>
                          <CheckCircleIcon
                            className={`h-4 w-4 ${checked ? "text-socx-ink" : "text-socx-muted dark:text-socx-muted-dark"}`}
                          />
                        </button>
                      )
                    })}
                  </div>
                </div>
              )
            )}
          </div>
        </section>

        <section className={`grid gap-4 md:grid-cols-2`}>
          <div className={cardClass}>
            <p className={labelClass}>Custom services</p>
            <h2 className="text-xl font-semibold">Add private lookups</h2>
            <p className="text-sm text-socx-muted dark:text-socx-muted-dark">
              Provide a name and URL template with the {"{ioc}"} placeholder.
              These appear in the Magic IOC context menu.
            </p>
            <div className="mt-4 space-y-3">
              <div className="space-y-1">
                <label className="text-xs uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                  IOC type
                </label>
                <select
                  value={newType}
                  onChange={(event) =>
                    setNewType(event.target.value as IOCType)
                  }
                  className={`${inputClass} bg-white dark:bg-socx-panel/60`}>
                  {supportedIOCTypes.map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-xs uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                  Service name
                </label>
                <input
                  type="text"
                  value={newName}
                  onChange={(event) => setNewName(event.target.value)}
                  placeholder="e.g., Internal Lookup"
                  className={inputClass}
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                  URL template
                </label>
                <input
                  type="text"
                  value={newURL}
                  onChange={(event) => setNewURL(event.target.value)}
                  placeholder="https://example.local/search/{ioc}"
                  className={inputClass}
                />
              </div>
              <button
                type="button"
                onClick={handleAddService}
                className="flex w-full items-center justify-center gap-2 rounded-full bg-socx-accent px-4 py-3 text-sm font-semibold text-socx-ink transition hover:bg-socx-accent-strong focus-visible:outline-none focus-visible:shadow-socx-focus">
                <MdAddCircle />
                Add service
              </button>
            </div>
          </div>

          <div className={`${cardClass} space-y-4`}>
            <div>
              <p className={labelClass}>Configured entries</p>
              <h2 className="text-xl font-semibold">Custom lookup catalog</h2>
            </div>
            {customServices.length === 0 ? (
              <p className="text-sm text-socx-muted dark:text-socx-muted-dark">
                No custom services defined yet.
              </p>
            ) : (
              <div className="space-y-3">
                {customServices.map((service, index) => (
                  <div
                    key={`${service.name}-${index}`}
                    className="rounded-2xl border border-socx-border-light p-4 dark:border-socx-border-dark">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <p className="text-sm font-semibold">{service.name}</p>
                        <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                          {service.type}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => onRemoveCustomService(index)}
                        className="inline-flex items-center gap-1 rounded-full border border-socx-border-light px-3 py-1 text-xs font-semibold text-socx-muted transition hover:border-socx-accent hover:text-socx-accent dark:border-socx-border-dark">
                        <MdDelete />
                        Remove
                      </button>
                    </div>
                    <p className="mt-2 break-all text-xs text-socx-muted dark:text-socx-muted-dark">
                      {service.url}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        <QueryPackSettings
          paletteEnabled={queryPaletteEnabled}
          menuEnabled={queryMenuEnabled}
          paletteScope={queryPaletteScope}
          onPaletteToggle={onQueryPaletteToggle}
          onMenuToggle={onQueryMenuToggle}
          onPaletteScopeChange={onQueryPaletteScopeChange}
        />

        <ShortcutSettings />
      </div>
    </div>
  )
}

export default OptionsUI

export const SETTINGS_BACKUP_SCHEMA = "socx.settings/v2"

/**
 * Persistent SOCx configuration. Runtime inputs, IOC history, provider response
 * caches and daily quota counters are deliberately excluded.
 */
export const SETTINGS_BACKUP_KEYS = [
  "virusTotalApiKey",
  "abuseIPDBApiKey",
  "nvdApiKey",
  "ipapiApiKey",
  "ipinfoApiKey",
  "ipinfoResolvedEndpoint",
  "proxyCheckApiKey",
  "selectedServices",
  "customServices",
  "ipapiEnrichmentEnabled",
  "ipinfoEnrichmentEnabled",
  "proxyCheckEnabled",
  "floatingButtonsEnabled",
  "servicePageCopyButtonsEnabled",
  "clipboardSanitizationEnabled",
  "magicIocTabGroupingEnabled",
  "apiCacheTtlMinutes",
  "isDarkMode",
  "bulkIpapiEnabled",
  "bulkIpinfoEnabled",
  "bulkProxyCheckEnabled",
  "subnetExtractorIpv4",
  "subnetExtractorIpv6",
  "subnetCheckConfidence",
  "abuseIPDBPaidPlan",
  "subnetIpapiEnabled",
  "subnetIpinfoEnabled",
  "queryPaletteEnabled",
  "queryContextMenuEnabled",
  "queryPaletteScope",
  "queryMergeTypes",
  "queryFavorites",
  "queryPackSources",
  "queryPackCache",
  "queryPackUserLibrary"
] as const

const backupKeys = new Set<string>(SETTINGS_BACKUP_KEYS)

export type SocxSettingsBackup = {
  schema: typeof SETTINGS_BACKUP_SCHEMA
  exportedAt: string
  extensionVersion: string
  settings: Record<string, unknown>
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  Boolean(value) && typeof value === "object" && !Array.isArray(value)

const validateSetting = (key: string, value: unknown): void => {
  const valid =
    key.endsWith("ApiKey") ||
    key === "ipinfoResolvedEndpoint" ||
    key === "queryPaletteScope"
      ? typeof value === "string"
      : [
            "customServices",
            "queryFavorites",
            "queryPackSources",
            "queryPackUserLibrary"
          ].includes(key)
        ? Array.isArray(value)
        : ["selectedServices", "queryPackCache"].includes(key)
          ? isRecord(value)
          : [
                "apiCacheTtlMinutes",
                "subnetCheckConfidence",
                "subnetExtractorIpv4",
                "subnetExtractorIpv6"
              ].includes(key)
            ? typeof value === "number" && Number.isFinite(value)
            : typeof value === "boolean"
  if (!valid) throw new Error(`Invalid value for SOCx setting: ${key}.`)
}

export const createSettingsBackup = (
  stored: Record<string, unknown>,
  extensionVersion: string,
  exportedAt = new Date().toISOString()
): SocxSettingsBackup => {
  const settings: Record<string, unknown> = {}
  for (const key of SETTINGS_BACKUP_KEYS) {
    if (
      Object.prototype.hasOwnProperty.call(stored, key) &&
      stored[key] !== undefined
    ) {
      validateSetting(key, stored[key])
      settings[key] = stored[key]
    }
  }
  return {
    schema: SETTINGS_BACKUP_SCHEMA,
    exportedAt,
    extensionVersion,
    settings
  }
}

export const parseSettingsBackup = (text: string): SocxSettingsBackup => {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new Error("The selected file is not valid JSON.")
  }

  if (
    !isRecord(parsed) ||
    ![SETTINGS_BACKUP_SCHEMA, "socx.settings/v1"].includes(
      parsed.schema as string
    )
  ) {
    throw new Error("This is not a supported SOCx settings backup.")
  }
  if (!isRecord(parsed.settings)) {
    throw new Error("The SOCx settings backup is missing its settings object.")
  }

  const settings: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(parsed.settings)) {
    if (!backupKeys.has(key)) continue
    let decoded = value
    // v1 exported Plasmo's raw JSON strings. Decode only that storage layer;
    // nested strings (tokens, templates, URLs) are user content.
    if (parsed.schema === "socx.settings/v1" && typeof value === "string") {
      try {
        decoded = JSON.parse(value)
      } catch {
        // Also accept v1 files containing ordinary, unencoded string values.
      }
    }
    validateSetting(key, decoded)
    settings[key] = decoded
  }

  return {
    schema: SETTINGS_BACKUP_SCHEMA,
    exportedAt:
      typeof parsed.exportedAt === "string" ? parsed.exportedAt : "unknown",
    extensionVersion:
      typeof parsed.extensionVersion === "string"
        ? parsed.extensionVersion
        : "unknown",
    settings
  }
}

export const settingsBackupFilename = (date = new Date()): string =>
  `socx-settings-${date.toISOString().slice(0, 10)}.json`

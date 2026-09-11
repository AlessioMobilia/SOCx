import { afterEach, describe, expect, it, vi } from "vitest"

import { Storage } from "@plasmohq/storage"

import {
  createSettingsBackup,
  parseSettingsBackup,
  SETTINGS_BACKUP_KEYS,
  SETTINGS_BACKUP_SCHEMA,
  settingsBackupFilename
} from "./settingsBackup"

describe("settings backup", () => {
  afterEach(() => vi.unstubAllGlobals())

  const settings = {
    virusTotalApiKey: "001234",
    abuseIPDBApiKey: "secret",
    nvdApiKey: "",
    ipapiApiKey: "false",
    ipinfoApiKey: 'token"with\\escapes',
    proxyCheckApiKey: '"literal quotes"',
    floatingButtonsEnabled: false,
    ipinfoResolvedEndpoint: "lite",
    ipapiEnrichmentEnabled: true,
    ipinfoEnrichmentEnabled: false,
    proxyCheckEnabled: true,
    servicePageCopyButtonsEnabled: false,
    clipboardSanitizationEnabled: true,
    magicIocTabGroupingEnabled: false,
    bulkIpapiEnabled: true,
    bulkIpinfoEnabled: false,
    bulkProxyCheckEnabled: true,
    subnetExtractorIpv4: 24,
    subnetExtractorIpv6: 64,
    abuseIPDBPaidPlan: false,
    subnetIpapiEnabled: true,
    subnetIpinfoEnabled: false,
    queryPaletteEnabled: true,
    queryContextMenuEnabled: false,
    queryMergeTypes: true,
    isDarkMode: true,
    apiCacheTtlMinutes: 0,
    subnetCheckConfidence: 75,
    queryPaletteScope: "all",
    selectedServices: { ip: ["VirusTotal"] },
    customServices: [
      { name: 'A "quoted" service', url: "https://example.com/{ioc}" }
    ],
    queryPackSources: [{ id: "team", token: '"private"' }],
    queryPackCache: { team: { template: 'field="value"\nnext' } },
    queryPackUserLibrary: [],
    queryFavorites: ["team::pack::query"]
  }

  it("round-trips through real Plasmo serialization repeatedly", async () => {
    expect(Object.keys(settings).sort()).toEqual(
      [...SETTINGS_BACKUP_KEYS].sort()
    )
    const raw: Record<string, unknown> = {}
    vi.stubGlobal("browser", {
      storage: {
        local: {
          get: async (keys = Object.keys(raw)) =>
            Object.fromEntries(
              keys
                .filter((key: string) => key in raw)
                .map((key: string) => [key, raw[key]])
            ),
          set: async (values: Record<string, unknown>) => {
            Object.assign(raw, values)
          }
        }
      }
    })
    const storage = new Storage({ area: "local" })
    await storage.setMany(settings)
    // The old export path returned serialized strings, including quoted keys.
    expect((await storage.getAll()).abuseIPDBApiKey).toBe('"secret"')
    for (let cycle = 0; cycle < 3; cycle++) {
      const backup = createSettingsBackup(
        await storage.getMany([...SETTINGS_BACKUP_KEYS]),
        "1.7.3"
      )
      const imported = parseSettingsBackup(JSON.stringify(backup))
      expect(imported.settings).toEqual(settings)
      await storage.setMany(imported.settings)
      expect(await storage.getMany(Object.keys(settings))).toEqual(settings)
    }
  })

  it("repairs the single raw storage layer in legacy backups", () => {
    const legacy = Object.fromEntries(
      Object.entries(settings).map(([key, value]) => [
        key,
        JSON.stringify(value)
      ])
    )
    expect(
      parseSettingsBackup(
        JSON.stringify({ schema: "socx.settings/v1", settings: legacy })
      ).settings
    ).toEqual(settings)
  })

  it.each([
    ["ipapiApiKey", 123],
    ["floatingButtonsEnabled", "false"],
    ["apiCacheTtlMinutes", "10"],
    ["customServices", {}],
    ["queryPackCache", []],
    ["queryFavorites", null]
  ])("rejects invalid %s types before import", (key, value) => {
    expect(() =>
      parseSettingsBackup(
        JSON.stringify({
          schema: SETTINGS_BACKUP_SCHEMA,
          settings: { [key]: value }
        })
      )
    ).toThrow(`Invalid value for SOCx setting: ${key}`)
  })

  it("includes API credentials and complete query-pack configuration", () => {
    const backup = createSettingsBackup(
      {
        abuseIPDBApiKey: "secret",
        queryPackSources: [{ id: "team", token: "private-token" }],
        queryPackCache: { team: { packs: [{ id: "pack" }] } },
        queryPackUserLibrary: [{ id: "mine" }],
        iocHistory: ["8.8.8.8"],
        "api-response-cache:ipapi:8.8.8.8": { value: {} },
        "VT_2026-08-24": 12
      },
      "1.6.0",
      "2026-08-24T10:00:00.000Z"
    )

    expect(backup.settings).toMatchObject({
      abuseIPDBApiKey: "secret",
      queryPackSources: [{ id: "team", token: "private-token" }],
      queryPackCache: { team: { packs: [{ id: "pack" }] } },
      queryPackUserLibrary: [{ id: "mine" }]
    })
    expect(backup.settings).not.toHaveProperty("iocHistory")
    expect(backup.settings).not.toHaveProperty("VT_2026-08-24")
  })

  it("validates imports and ignores settings unknown to this version", () => {
    const backup = parseSettingsBackup(
      JSON.stringify({
        schema: SETTINGS_BACKUP_SCHEMA,
        exportedAt: "2026-08-24T10:00:00.000Z",
        extensionVersion: "1.6.0",
        settings: {
          ipapiApiKey: "key",
          queryPackSources: [],
          unsupportedFutureSetting: true
        }
      })
    )

    expect(backup.settings).toEqual({
      ipapiApiKey: "key",
      queryPackSources: []
    })
    expect(() => parseSettingsBackup("not json")).toThrow("not valid JSON")
    expect(() =>
      parseSettingsBackup(JSON.stringify({ schema: "some-app/v1" }))
    ).toThrow("not a supported SOCx")
  })

  it("uses a stable dated filename", () => {
    expect(settingsBackupFilename(new Date("2026-08-24T23:59:00Z"))).toBe(
      "socx-settings-2026-08-24.json"
    )
  })
})

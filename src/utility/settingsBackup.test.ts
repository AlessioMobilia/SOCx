import { describe, expect, it } from "vitest"

import {
  createSettingsBackup,
  parseSettingsBackup,
  SETTINGS_BACKUP_SCHEMA,
  settingsBackupFilename
} from "./settingsBackup"

describe("settings backup", () => {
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

import { afterEach, describe, expect, it, vi } from "vitest"

import { Storage } from "@plasmohq/storage"

import { getSubnetReportedCount, summarizeAbuseSubnet } from "./abuseSubnet"
import { checkAbuseIPDBSubnet, checkIpinfo } from "./api"
import { calculateIPNetwork } from "./ipCalculator"
import { IPINFO_API_KEY, IPINFO_ENDPOINT_KEY } from "./ipEnrichment"
import { clearApiResponseCache } from "./requestCoordinator"

vi.mock("@plasmohq/storage", () => {
  const values = new Map<string, unknown>([["abuseIPDBApiKey", "fixture-key"]])
  return {
    Storage: class {
      async get(key: string) {
        return values.get(key)
      }
      async getAll() {
        return Object.fromEntries(values)
      }
      async set(key: string, value: unknown) {
        values.set(key, value)
      }
      async remove(key: string) {
        values.delete(key)
      }
    }
  }
})

const block = {
  data: {
    networkAddress: "8.8.8.0",
    minAddress: "8.8.8.200",
    reportedAddress: [
      { ipAddress: "8.8.8.201", abuseConfidenceScore: 80, numReports: 2 },
      { ipAddress: "8.8.8.202", abuseConfidenceScore: 0, numReports: 1 },
      { ipAddress: "8.8.8.203", abuseConfidenceScore: 20, numReports: 1 },
      { ipAddress: "8.8.8.204", abuseConfidenceScore: 0, numReports: 0 }
    ]
  }
}

afterEach(async () => {
  vi.unstubAllGlobals()
  await clearApiResponseCache()
})

describe("AbuseIPDB subnet checks", () => {
  it("does not start the sample lookup after a block request is cancelled", async () => {
    const controller = new AbortController()
    const fetchMock = vi.fn(
      (_url: string, init: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener(
            "abort",
            () => reject(init.signal?.reason),
            { once: true }
          )
        })
    )
    vi.stubGlobal("fetch", fetchMock)
    const result = checkAbuseIPDBSubnet(calculateIPNetwork("8.8.8.0", 24)!, {
      paidPlan: false,
      signal: controller.signal
    })
    const rejected = expect(result).rejects.toMatchObject({
      name: "AbortError"
    })
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1))
    controller.abort()
    await rejected
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it("counts reports at every confidence threshold and reads legacy results", () => {
    const { data } = summarizeAbuseSubnet(block)
    const expected = [3, 2, 2, 1, 1, 0]
    const thresholds = [0, 1, 20, 21, 80, 81]
    expect(
      thresholds.map((score) => getSubnetReportedCount(data, score))
    ).toEqual(expected)
    expect(
      thresholds.map((score) => getSubnetReportedCount(block.data, score))
    ).toEqual(expected)
    expect(data).not.toHaveProperty("reportedAddress")
  })

  it.each([
    ["8.8.8.8", 24, "8.8.8.1"],
    ["8.8.8.8", 31, "8.8.8.8"],
    ["8.8.8.8", 32, "8.8.8.8"],
    ["2606:4700::1234", 64, "2606:4700::"],
    ["2606:4700::1235", 127, "2606:4700::1234"],
    ["2606:4700::1235", 128, "2606:4700::1235"]
  ])(
    "samples the first usable address of %s/%i (%s)",
    async (address, prefix, first) => {
      const fetchMock = vi
        .fn()
        .mockImplementationOnce(() => Promise.resolve(Response.json(block)))
        .mockImplementationOnce(() =>
          Promise.resolve(
            Response.json({
              data: {
                ipAddress: first,
                isp: "Example ISP",
                abuseConfidenceScore: 100,
                totalReports: 9
              }
            })
          )
        )
      vi.stubGlobal("fetch", fetchMock)
      const info = calculateIPNetwork(address, prefix)!
      const result = await checkAbuseIPDBSubnet(info, { paidPlan: false })
      const [blockUrl, ipUrl] = fetchMock.mock.calls.map(
        ([url]) => new URL(url)
      )
      expect(blockUrl.searchParams.get("network")).toBe(info.cidr)
      expect(ipUrl.searchParams.get("ipAddress")).toBe(first)
      expect(ipUrl.searchParams.has("verbose")).toBe(false)
      expect(result.addressSample).toEqual({
        ip: first,
        fields: [{ label: "ISP", value: "Example ISP" }]
      })
      expect(getSubnetReportedCount(result.data)).toBe(3)
    }
  )

  it("preserves the verdict of an empty block when the attribution lookup fails", async () => {
    const fetchMock = vi
      .fn()
      .mockImplementationOnce(() =>
        Promise.resolve(Response.json({ data: { reportedAddress: [] } }))
      )
      .mockImplementationOnce(() =>
        Promise.resolve(new Response("", { status: 429 }))
      )
    vi.stubGlobal("fetch", fetchMock)
    const result = await checkAbuseIPDBSubnet(
      calculateIPNetwork("8.8.8.0", 24)!,
      { paidPlan: false }
    )
    expect(getSubnetReportedCount(result.data)).toBe(0)
    expect(result.addressSample).toEqual({ ip: "8.8.8.1", fields: [] })
    expect(result.error).toBeUndefined()
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it("skips non-public and unsupported blocks and validates a paid block response", async () => {
    const fetchMock = vi.fn(async () => Response.json({ data: {} }))
    vi.stubGlobal("fetch", fetchMock)
    const privateBlock = calculateIPNetwork("10.0.0.0", 24)!
    const largeBlock = calculateIPNetwork("8.8.0.0", 16)!
    expect(
      await checkAbuseIPDBSubnet(privateBlock, { paidPlan: true })
    ).toMatchObject({ skipped: true })
    expect(
      await checkAbuseIPDBSubnet(largeBlock, { paidPlan: false })
    ).toMatchObject({ skipped: true })
    expect(fetchMock).not.toHaveBeenCalled()
    expect(await checkAbuseIPDBSubnet(largeBlock, { paidPlan: true })).toEqual({
      error: "AbuseIPDB returned an invalid subnet response."
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})

describe("IPinfo credential changes", () => {
  it("probes the new token's endpoint instead of reusing the old Lite mode", async () => {
    const storage = new Storage({ area: "local" })
    await storage.remove(IPINFO_ENDPOINT_KEY)
    await storage.set(IPINFO_API_KEY, "fixture-lite")
    const fetchMock = vi.fn(async (url: string, init: RequestInit) => {
      if (
        new Headers(init.headers).get("Authorization") === "Bearer fixture-lite"
      ) {
        return url.includes("/lookup/")
          ? new Response("", { status: 403 })
          : Response.json({ as_name: "Lite network" })
      }
      return Response.json({ as: { name: "New network" } })
    })
    vi.stubGlobal("fetch", fetchMock)
    await expect(checkIpinfo("8.8.8.8")).resolves.toEqual({
      as_name: "Lite network"
    })
    await storage.set(IPINFO_API_KEY, "fixture-core")
    await expect(checkIpinfo("8.8.8.8")).resolves.toEqual({
      as: { name: "New network" }
    })
    expect(fetchMock.mock.calls.map(([url]) => new URL(url).pathname)).toEqual([
      "/lookup/8.8.8.8",
      "/lite/8.8.8.8",
      "/lookup/8.8.8.8"
    ])
  })
})

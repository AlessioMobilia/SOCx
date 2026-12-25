import { describe, expect, it, vi } from "vitest"

import {
  ApiRequestCoordinator,
  ApiRequestError,
  selectStaleCacheKeys,
  type RequestCacheStore
} from "./requestCoordinator"

const createMemoryStore = (): RequestCacheStore => {
  const values = new Map<string, any>()
  return {
    get: async (key) => values.get(key),
    set: async (key, value) => {
      values.set(key, value)
    },
    remove: async (key) => {
      values.delete(key)
    },
    clear: async () => {
      values.clear()
    }
  }
}

const zeroIntervals = {
  VirusTotal: 0,
  AbuseIPDB: 0,
  IPAPI: 0,
  ProxyCheck: 0,
  NVD: 0
} as const

describe("API request coordinator", () => {
  it("drops expired responses, then the oldest beyond the size budget", () => {
    const entry = (storedAt: number, expiresAt: number) =>
      JSON.stringify({ storedAt, expiresAt, value: "x".repeat(100) })
    const size = entry(10, 99).length
    expect(
      selectStaleCacheKeys(
        {
          "api-response-cache:expired": entry(1, 5),
          "api-response-cache:oldest": entry(10, 99),
          "api-response-cache:newer": entry(20, 99),
          "api-response-cache:newest": entry(30, 99),
          "api-response-cache:broken": "{",
          virusTotalApiKey: '"untouched"'
        },
        50,
        size * 2
      ).sort()
    ).toEqual([
      "api-response-cache:broken",
      "api-response-cache:expired",
      "api-response-cache:oldest"
    ])
  })

  it("isolates persisted responses by provider credential without storing the key", async () => {
    const cacheStore = createMemoryStore()
    const write = vi.spyOn(cacheStore, "set")
    const options = { cacheStore, providerIntervals: zeroIntervals }
    const request = vi
      .fn()
      .mockResolvedValueOnce("key A result")
      .mockResolvedValueOnce("key B result")
    const lookup = {
      provider: "AbuseIPDB" as const,
      cacheKey: "block",
      request
    }
    await expect(
      new ApiRequestCoordinator(options).run({
        ...lookup,
        credential: "fixture-credential-a"
      })
    ).resolves.toBe("key A result")
    await expect(
      new ApiRequestCoordinator(options).run({
        ...lookup,
        credential: "fixture-credential-b"
      })
    ).resolves.toBe("key B result")
    await expect(
      new ApiRequestCoordinator(options).run({
        ...lookup,
        credential: "fixture-credential-a"
      })
    ).resolves.toBe("key A result")
    expect(request).toHaveBeenCalledTimes(2)
    expect(write.mock.calls.map(([key]) => key)).toEqual([
      expect.stringMatching(/^api-response-cache:AbuseIPDB:[0-9a-f]{64}$/),
      expect.stringMatching(/^api-response-cache:AbuseIPDB:[0-9a-f]{64}$/)
    ])
    expect(write.mock.calls[0][0]).not.toBe(write.mock.calls[1][0])
  })

  it("aborts an active provider request when the last consumer cancels", async () => {
    const controller = new AbortController()
    const request = vi.fn(
      (signal: AbortSignal) =>
        new Promise((_resolve, reject) => {
          signal.addEventListener("abort", () => reject(signal.reason), {
            once: true
          })
        })
    )
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      providerIntervals: zeroIntervals
    })
    const pending = coordinator.run({
      provider: "AbuseIPDB",
      cacheKey: "block",
      request,
      signal: controller.signal
    })
    const rejected = expect(pending).rejects.toMatchObject({
      name: "AbortError"
    })
    await vi.waitFor(() => expect(request).toHaveBeenCalledTimes(1))
    controller.abort()
    await rejected
    expect(request.mock.calls[0][0].aborted).toBe(true)
    await expect(
      coordinator.run({
        provider: "AbuseIPDB",
        cacheKey: "block",
        request: async () => "new response"
      })
    ).resolves.toBe("new response")
  })

  it("keeps a shared provider request active for a second consumer", async () => {
    const controller = new AbortController()
    let finish!: (value: string) => void
    const request = vi.fn(
      (_signal: AbortSignal) =>
        new Promise<string>((resolve) => {
          finish = resolve
        })
    )
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      providerIntervals: zeroIntervals
    })
    const lookup = {
      provider: "AbuseIPDB" as const,
      cacheKey: "block",
      request
    }
    const pending = coordinator.run({ ...lookup, signal: controller.signal })
    const rejected = expect(pending).rejects.toMatchObject({
      name: "AbortError"
    })
    const shared = coordinator.run(lookup)
    await vi.waitFor(() => expect(request).toHaveBeenCalledTimes(1))
    controller.abort()
    await rejected
    expect(request.mock.calls[0][0].aborted).toBe(false)
    finish("result")
    await expect(shared).resolves.toBe("result")
  })

  it("surfaces quota backoff that would outlast the inline retry window", async () => {
    const sleep = vi.fn(async () => {})
    const error = new ApiRequestError("Quota exceeded", 429, 60_000)
    const request = vi.fn().mockRejectedValue(error)
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      providerIntervals: zeroIntervals,
      sleep
    })
    await expect(
      coordinator.run({ provider: "AbuseIPDB", cacheKey: "block", request })
    ).rejects.toBe(error)
    expect(request).toHaveBeenCalledTimes(1)
    expect(sleep).not.toHaveBeenCalled()
  })

  it("serves successful responses from the short-lived cache", async () => {
    let now = 1_000
    const request = vi.fn().mockResolvedValue({ verdict: "clean" })
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      cacheTtlMs: 100,
      now: () => now,
      providerIntervals: zeroIntervals
    })

    const options = {
      provider: "VirusTotal" as const,
      cacheKey: "ip:203.0.113.10",
      request
    }
    expect(await coordinator.run(options)).toEqual({ verdict: "clean" })
    expect(await coordinator.run(options)).toEqual({ verdict: "clean" })
    expect(request).toHaveBeenCalledTimes(1)

    now += 101
    await coordinator.run(options)
    expect(request).toHaveBeenCalledTimes(2)
  })

  it("deduplicates simultaneous requests for the same provider and IOC", async () => {
    let resolveRequest: (value: string) => void = () => undefined
    const pendingRequest = new Promise<string>((resolve) => {
      resolveRequest = resolve
    })
    const request = vi.fn(() => pendingRequest)
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      providerIntervals: zeroIntervals
    })

    const options = {
      provider: "AbuseIPDB" as const,
      cacheKey: "ip:198.51.100.8",
      request
    }
    const first = coordinator.run(options)
    const second = coordinator.run(options)
    resolveRequest("done")

    await expect(Promise.all([first, second])).resolves.toEqual([
      "done",
      "done"
    ])
    expect(request).toHaveBeenCalledTimes(1)
  })

  it("retries transient failures with exponential backoff", async () => {
    const sleep = vi.fn().mockResolvedValue(undefined)
    const request = vi
      .fn()
      .mockRejectedValueOnce(new ApiRequestError("busy", 503))
      .mockRejectedValueOnce(new ApiRequestError("limited", 429, 2_000))
      .mockResolvedValue("ok")
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      providerIntervals: zeroIntervals,
      sleep
    })

    await expect(
      coordinator.run({
        provider: "IPAPI",
        cacheKey: "ip:192.0.2.4",
        request
      })
    ).resolves.toBe("ok")
    expect(sleep).toHaveBeenNthCalledWith(1, 750)
    expect(sleep).toHaveBeenNthCalledWith(2, 2_000)
  })

  it("runs different requests for the same provider sequentially", async () => {
    let finishFirst: () => void = () => undefined
    const firstPending = new Promise<void>((resolve) => {
      finishFirst = resolve
    })
    const firstRequest = vi.fn(() => firstPending.then(() => "first"))
    const secondRequest = vi.fn().mockResolvedValue("second")
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      providerIntervals: zeroIntervals
    })

    const first = coordinator.run({
      provider: "AbuseIPDB",
      cacheKey: "ip:192.0.2.1",
      request: firstRequest
    })
    // Keys are hashed asynchronously, so two calls may be queued in any order.
    await vi.waitFor(() => expect(firstRequest).toHaveBeenCalledTimes(1))
    const second = coordinator.run({
      provider: "AbuseIPDB",
      cacheKey: "ip:192.0.2.2",
      request: secondRequest
    })
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(secondRequest).not.toHaveBeenCalled()

    finishFirst()
    await expect(Promise.all([first, second])).resolves.toEqual([
      "first",
      "second"
    ])
  })

  it("clears cached responses on demand", async () => {
    const request = vi.fn().mockResolvedValue("fresh")
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      providerIntervals: zeroIntervals
    })
    const options = {
      provider: "ProxyCheck" as const,
      cacheKey: "ip:192.0.2.7",
      request
    }

    await coordinator.run(options)
    await coordinator.clearCache()
    await coordinator.run(options)
    expect(request).toHaveBeenCalledTimes(2)
  })

  it("allows a request-specific provider interval", async () => {
    let now = 1_000
    const sleep = vi.fn(async (ms: number) => {
      now += ms
    })
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      now: () => now,
      sleep,
      providerIntervals: { ...zeroIntervals, NVD: 6_500 }
    })

    await coordinator.run({
      provider: "NVD",
      cacheKey: "CVE-2024-0001",
      minimumIntervalMs: 1_000,
      request: async () => "first"
    })
    await coordinator.run({
      provider: "NVD",
      cacheKey: "CVE-2024-0002",
      minimumIntervalMs: 1_000,
      request: async () => "second"
    })

    expect(sleep).toHaveBeenCalledWith(1_000)
  })

  it("honours the configured cache window on every lookup", async () => {
    let now = 1_000
    let ttlMs = 600_000
    const request = vi.fn().mockResolvedValue({ verdict: "clean" })
    const coordinator = new ApiRequestCoordinator({
      cacheStore: createMemoryStore(),
      resolveCacheTtlMs: async () => ttlMs,
      now: () => now,
      providerIntervals: zeroIntervals
    })

    const options = {
      provider: "AbuseIPDB" as const,
      cacheKey: "ip:203.0.113.10",
      request
    }

    await coordinator.run(options)
    now += 300_000
    await coordinator.run(options)
    expect(request).toHaveBeenCalledTimes(1)

    // Shortening the window must expire the entry that is already stored.
    ttlMs = 120_000
    await coordinator.run(options)
    expect(request).toHaveBeenCalledTimes(2)
  })
})

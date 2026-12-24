import { Storage } from "@plasmohq/storage"

import { API_CACHE_TTL_MS, readApiCacheTtlMs } from "./apiCacheConfig"

export type ApiProvider =
  "VirusTotal" | "AbuseIPDB" | "IPAPI" | "IPinfo" | "ProxyCheck" | "NVD"

type CacheRecord<T> = {
  expiresAt: number
  // Recorded so that shortening the configured TTL expires existing entries
  // immediately instead of honouring the window they were written with.
  storedAt?: number
  value: T
}

export interface RequestCacheStore {
  get<T>(key: string): Promise<CacheRecord<T> | undefined>
  set<T>(key: string, value: CacheRecord<T>): Promise<void>
  remove(key: string): Promise<void>
  clear(): Promise<void>
}

type CoordinatorOptions = {
  cacheStore?: RequestCacheStore
  now?: () => number
  sleep?: (ms: number) => Promise<void>
  providerIntervals?: Partial<Record<ApiProvider, number>>
  cacheTtlMs?: number
  resolveCacheTtlMs?: () => Promise<number>
}

type CoordinatedRequest<T> = {
  provider: ApiProvider
  cacheKey: string
  credential?: string
  signal?: AbortSignal
  request: (signal: AbortSignal) => Promise<T>
  maxRetries?: number
  minimumIntervalMs?: number
}

type InFlightRequest = {
  controller: AbortController
  result: Promise<unknown>
  consumers: number
}

const CACHE_PREFIX = "api-response-cache:"
const MAX_CACHE_ENTRY_CHARS = 750_000
// storage.local holds 10 MB for everything SOCx saves. Responses may use less
// than half of it, or settings and query packs would stop being saved.
const MAX_CACHE_TOTAL_CHARS = 4_000_000
const WRITES_BETWEEN_PRUNES = 20
const MAX_INLINE_RETRY_DELAY_MS = 15_000
const DEFAULT_PROVIDER_INTERVALS: Record<ApiProvider, number> = {
  VirusTotal: 15_000,
  AbuseIPDB: 250,
  IPAPI: 250,
  IPinfo: 250,
  ProxyCheck: 250,
  NVD: 6_500
}

const storage = new Storage({ area: "local" })

export const digestApiKey = async (value: string): Promise<string> => {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  )
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("")
}

const awaitUntilAborted = <T>(
  result: Promise<T>,
  signal: AbortSignal
): Promise<T> =>
  new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason)
    if (signal.aborted) abort()
    else signal.addEventListener("abort", abort, { once: true })
    void result
      .then(resolve, reject)
      .finally(() => signal.removeEventListener("abort", abort))
  })

/**
 * Cached responses to drop: the expired ones, then the oldest until the rest
 * fits. `entries` are the raw serialized values, as storage holds them.
 */
export const selectStaleCacheKeys = (
  entries: Record<string, unknown>,
  now: number,
  maxChars = MAX_CACHE_TOTAL_CHARS
): string[] => {
  const stale: string[] = []
  const live: { key: string; storedAt: number; size: number }[] = []
  for (const [key, raw] of Object.entries(entries)) {
    if (!key.startsWith(CACHE_PREFIX)) continue
    const text = typeof raw === "string" ? raw : (JSON.stringify(raw) ?? "")
    let record: Partial<CacheRecord<unknown>> | null = null
    try {
      record = JSON.parse(text)
    } catch {
      // An unreadable entry can never be served.
    }
    if (!record || !(Number(record.expiresAt) > now)) {
      stale.push(key)
    } else {
      live.push({ key, storedAt: record.storedAt ?? 0, size: text.length })
    }
  }
  let total = live.reduce((sum, entry) => sum + entry.size, 0)
  for (const entry of live.sort((a, b) => a.storedAt - b.storedAt)) {
    if (total <= maxChars) break
    stale.push(entry.key)
    total -= entry.size
  }
  return stale
}

const pruneCache = async (): Promise<void> => {
  const stale = selectStaleCacheKeys(await storage.getAll(), Date.now())
  await Promise.all(stale.map((key) => storage.remove(key)))
}

let writesUntilPrune = 0

const persistentCacheStore: RequestCacheStore = {
  get: <T>(key: string) => storage.get<CacheRecord<T>>(key),
  set: async <T>(key: string, value: CacheRecord<T>) => {
    if (writesUntilPrune <= 0) {
      writesUntilPrune = WRITES_BETWEEN_PRUNES
      await pruneCache()
    }
    writesUntilPrune -= 1
    await storage.set(key, value)
  },
  remove: (key: string) => storage.remove(key),
  clear: async () => {
    const all = await storage.getAll()
    const keys = Object.keys(all).filter((key) => key.startsWith(CACHE_PREFIX))
    await Promise.all(keys.map((key) => storage.remove(key)))
  }
}

export class ApiRequestError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly retryAfterMs?: number
  ) {
    super(message)
    this.name = "ApiRequestError"
  }
}

const isTransientError = (error: unknown): boolean => {
  if (error instanceof ApiRequestError) {
    return [408, 425, 429, 500, 502, 503, 504].includes(error.status)
  }
  return error instanceof TypeError
}

export class ApiRequestCoordinator {
  private readonly cacheStore: RequestCacheStore
  private readonly now: () => number
  private readonly sleep: (ms: number) => Promise<void>
  private readonly providerIntervals: Record<ApiProvider, number>
  private readonly cacheTtlMs?: number
  private readonly resolveCacheTtlMs: () => Promise<number>
  private readonly providerQueues = new Map<ApiProvider, Promise<void>>()
  private readonly providerLastStartedAt = new Map<ApiProvider, number>()
  private readonly inFlight = new Map<string, InFlightRequest>()
  private cacheGeneration = 0

  constructor(options: CoordinatorOptions = {}) {
    this.cacheStore = options.cacheStore ?? persistentCacheStore
    this.now = options.now ?? Date.now
    this.sleep =
      options.sleep ??
      ((ms) => new Promise((resolve) => setTimeout(resolve, ms)))
    this.providerIntervals = {
      ...DEFAULT_PROVIDER_INTERVALS,
      ...options.providerIntervals
    }
    this.cacheTtlMs = options.cacheTtlMs
    this.resolveCacheTtlMs =
      options.resolveCacheTtlMs ??
      (async () => {
        try {
          return await readApiCacheTtlMs()
        } catch {
          return API_CACHE_TTL_MS
        }
      })
  }

  private async currentCacheTtlMs(): Promise<number> {
    if (typeof this.cacheTtlMs === "number") {
      return this.cacheTtlMs
    }
    return this.resolveCacheTtlMs()
  }

  async run<T>({
    provider,
    cacheKey,
    credential,
    signal,
    request,
    maxRetries = 2,
    minimumIntervalMs
  }: CoordinatedRequest<T>): Promise<T> {
    signal?.throwIfAborted()
    const requestKey = JSON.stringify([provider, cacheKey, credential])
    let active = this.inFlight.get(requestKey)
    if (!active) {
      const controller = new AbortController()
      const result = this.runInternal(
        provider,
        requestKey,
        request,
        controller.signal,
        maxRetries,
        this.cacheGeneration,
        minimumIntervalMs
      ).finally(() => {
        if (this.inFlight.get(requestKey)?.controller === controller) {
          this.inFlight.delete(requestKey)
        }
      })
      active = { controller, result, consumers: 0 }
      this.inFlight.set(requestKey, active)
    }

    active.consumers += 1
    try {
      const result = active.result as Promise<T>
      return await (signal ? awaitUntilAborted(result, signal) : result)
    } finally {
      active.consumers -= 1
      if (active.consumers === 0 && this.inFlight.get(requestKey) === active) {
        this.inFlight.delete(requestKey)
        active.controller.abort()
      }
    }
  }

  async clearCache(): Promise<void> {
    this.cacheGeneration += 1
    await this.cacheStore.clear()
  }

  private async runInternal<T>(
    provider: ApiProvider,
    requestKey: string,
    request: (signal: AbortSignal) => Promise<T>,
    signal: AbortSignal,
    maxRetries: number,
    generation: number,
    minimumIntervalMs?: number
  ): Promise<T> {
    const storageKey = `${CACHE_PREFIX}${provider}:${await digestApiKey(requestKey)}`
    const cacheTtlMs = await this.currentCacheTtlMs()
    signal.throwIfAborted()
    let cached: CacheRecord<T> | undefined
    try {
      cached = await this.cacheStore.get<T>(storageKey)
    } catch (error) {
      console.warn("Unable to read the API response cache:", error)
    }
    signal.throwIfAborted()
    if (cached) {
      // The configured TTL wins over the one the entry was written with, so a
      // shorter window takes effect on the next lookup.
      const expiresAt =
        typeof cached.storedAt === "number"
          ? Math.min(cached.expiresAt, cached.storedAt + cacheTtlMs)
          : cached.expiresAt
      if (expiresAt > this.now()) return cached.value
      try {
        await this.cacheStore.remove(storageKey)
      } catch (error) {
        console.warn("Unable to remove an expired API cache entry:", error)
      }
    }

    const value = await this.enqueue(provider, () =>
      this.executeWithRetry(
        provider,
        request,
        signal,
        maxRetries,
        minimumIntervalMs
      )
    )
    signal.throwIfAborted()
    if (generation === this.cacheGeneration && this.isCacheable(value)) {
      try {
        const storedAt = this.now()
        await this.cacheStore.set(storageKey, {
          expiresAt: storedAt + cacheTtlMs,
          storedAt,
          value
        })
      } catch (error) {
        console.warn("Unable to persist an API cache entry:", error)
      }
    }
    return value
  }

  private enqueue<T>(
    provider: ApiProvider,
    task: () => Promise<T>
  ): Promise<T> {
    const previous = this.providerQueues.get(provider) ?? Promise.resolve()
    const execution = previous.catch(() => undefined).then(task)
    this.providerQueues.set(
      provider,
      execution.then(
        () => undefined,
        () => undefined
      )
    )
    return execution
  }

  private async executeWithRetry<T>(
    provider: ApiProvider,
    request: (signal: AbortSignal) => Promise<T>,
    signal: AbortSignal,
    maxRetries: number,
    minimumIntervalMs?: number
  ): Promise<T> {
    let attempt = 0
    while (true) {
      try {
        await this.waitForProvider(provider, signal, minimumIntervalMs)
        return await request(signal)
      } catch (error) {
        signal.throwIfAborted()
        if (attempt >= maxRetries || !isTransientError(error)) throw error
        const retryAfterMs =
          error instanceof ApiRequestError ? error.retryAfterMs : undefined
        const backoffMs = retryAfterMs ?? 750 * 2 ** attempt
        if (backoffMs > MAX_INLINE_RETRY_DELAY_MS) throw error
        attempt += 1
        await awaitUntilAborted(this.sleep(backoffMs), signal)
      }
    }
  }

  private async waitForProvider(
    provider: ApiProvider,
    signal: AbortSignal,
    minimumIntervalMs?: number
  ): Promise<void> {
    const interval = minimumIntervalMs ?? this.providerIntervals[provider]
    const lastStartedAt = this.providerLastStartedAt.get(provider)
    if (lastStartedAt !== undefined) {
      const waitMs = Math.max(0, interval - (this.now() - lastStartedAt))
      if (waitMs > 0 && !signal.aborted) {
        await awaitUntilAborted(this.sleep(waitMs), signal)
      }
    }
    signal.throwIfAborted()
    this.providerLastStartedAt.set(provider, this.now())
  }

  private isCacheable(value: unknown): boolean {
    try {
      return JSON.stringify(value).length <= MAX_CACHE_ENTRY_CHARS
    } catch {
      return false
    }
  }
}

export const apiRequestCoordinator = new ApiRequestCoordinator()

export const clearApiResponseCache = (): Promise<void> =>
  apiRequestCoordinator.clearCache()

import { Storage } from "@plasmohq/storage"

import {
  summarizeAbuseSubnet,
  type AbuseSubnetData,
  type AbuseSubnetResult
} from "./abuseSubnet"
import { getAbuseNetworkFields } from "./intelFormatting"
import type { IPNetworkInfo } from "./ipCalculator"
import {
  IPAPI_API_KEY,
  IPINFO_API_KEY,
  IPINFO_ENDPOINT_KEY
} from "./ipEnrichment"
import {
  apiRequestCoordinator,
  ApiRequestError,
  digestApiKey,
  type ApiProvider
} from "./requestCoordinator"

const storage = new Storage({ area: "local" })

const parseRetryAfterMs = (response: Response): number | undefined => {
  const value = response.headers.get("Retry-After")
  if (!value) return undefined
  const seconds = Number(value)
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000)
  const retryDate = new Date(value).getTime()
  return Number.isNaN(retryDate)
    ? undefined
    : Math.max(0, retryDate - Date.now())
}

const readErrorDetails = async (response: Response): Promise<string> => {
  const headerMessage = response.headers.get("message")
  if (headerMessage) return headerMessage
  try {
    const text = await response.text()
    return text || response.statusText
  } catch {
    return response.statusText
  }
}

const fetchProviderJson = <T>({
  provider,
  cacheKey,
  credential,
  signal,
  url,
  init,
  counterName,
  mapResponse,
  maxRetries,
  notFoundAsNull = false,
  minimumIntervalMs
}: {
  provider: ApiProvider
  cacheKey: string
  credential?: string
  signal?: AbortSignal
  url: string
  init: RequestInit
  counterName: string
  mapResponse?: (payload: unknown) => T
  maxRetries?: number
  notFoundAsNull?: boolean
  minimumIntervalMs?: number
}): Promise<T | null> =>
  apiRequestCoordinator.run({
    provider,
    cacheKey,
    credential,
    signal,
    maxRetries,
    minimumIntervalMs,
    request: async (requestSignal) => {
      const response = await fetch(url, {
        ...init,
        credentials: "omit",
        redirect: "error",
        signal: AbortSignal.any([requestSignal, AbortSignal.timeout(15_000)])
      })
      if (notFoundAsNull && response.status === 404) return null
      if (!response.ok) {
        const details = await readErrorDetails(response)
        throw new ApiRequestError(
          `${provider} API error (${response.status}): ${details}`,
          response.status,
          parseRetryAfterMs(response)
        )
      }
      const payload = await response.json()
      await incrementDailyCounter(counterName)
      return mapResponse ? mapResponse(payload) : (payload as T)
    }
  })

const base64UrlId = (value: string): string => {
  const encodeWithBrowser = (): string | null => {
    if (typeof btoa !== "function") {
      return null
    }
    try {
      return btoa(unescape(encodeURIComponent(value)))
    } catch (err) {
      console.warn("btoa failed to encode URL, trying Buffer fallback:", err)
      return null
    }
  }

  const encodeWithBuffer = (): string | null => {
    const bufferCtor = (
      globalThis as {
        Buffer?: {
          from: (
            value: string,
            encoding: string
          ) => { toString: (enc: string) => string }
        }
      }
    ).Buffer
    if (bufferCtor?.from) {
      return bufferCtor.from(value, "utf-8").toString("base64")
    }
    return null
  }

  const encoded = encodeWithBrowser() ?? encodeWithBuffer()
  if (!encoded) {
    throw new Error("No base64 encoder available for URL processing.")
  }

  return encoded.replace(/=+$/u, "")
}

// ---------------- VIRUSTOTAL ----------------

export const checkVirusTotal = async (
  ioc: string,
  type: string
): Promise<any> => {
  const supportedTypes = ["ip", "domain", "url", "hash"]
  if (!supportedTypes.includes(type.toLowerCase())) {
    throw new Error(`Unsupported IOC type for VirusTotal: ${type}`)
  }

  const apiKey = await storage.get<string>("virusTotalApiKey")
  if (!apiKey) {
    throw new Error("VirusTotal API key not found.")
  }

  let url: string
  switch (type.toLowerCase()) {
    case "ip":
      url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ioc)}`
      break
    case "domain":
      url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(ioc)}`
      break
    case "url": {
      const vtId = base64UrlId(ioc)
      url = `https://www.virustotal.com/api/v3/urls/${vtId}`
      break
    }
    case "hash":
      url = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(ioc)}`
      break
    default:
      throw new Error(`Unsupported IOC type for VirusTotal: ${type}`)
  }

  return fetchAPIVT(url, apiKey, `${type.toLowerCase()}:${ioc}`)
}

export const fetchAPIVT = (
  url: string,
  apiKey: string,
  cacheKey = url
): Promise<any | null> =>
  fetchProviderJson({
    provider: "VirusTotal",
    cacheKey,
    credential: apiKey,
    url,
    init: {
      method: "GET",
      headers: {
        accept: "application/json",
        "x-apikey": apiKey
      }
    },
    counterName: "VT",
    notFoundAsNull: true
  })

// ---------------- ABUSEIPDB ----------------

export const checkAbuseIPDB = async (
  ioc: string,
  verbose = true,
  signal?: AbortSignal
): Promise<any> => {
  const apiKey = await storage.get<string>("abuseIPDBApiKey")
  if (!apiKey) {
    throw new Error("AbuseIPDB API key not found.")
  }

  return requestAbuseIP(ioc, apiKey, verbose, signal)
}

const requestAbuseIP = (
  ioc: string,
  apiKey: string,
  verbose: boolean,
  signal?: AbortSignal
) => {
  const url = new URL("https://api.abuseipdb.com/api/v2/check")
  url.searchParams.set("ipAddress", ioc)
  url.searchParams.set("maxAgeInDays", "30")
  if (verbose) url.searchParams.set("verbose", "")
  return fetchAPIAbuse(
    url.toString(),
    apiKey,
    `ip:${ioc}:30:${verbose ? "verbose" : "summary"}`,
    {
      maxRetries: verbose ? undefined : 0,
      signal
    }
  )
}

export const checkAbuseIPDBSubnet = async (
  info: IPNetworkInfo,
  {
    paidPlan,
    maxAgeInDays,
    signal
  }: {
    paidPlan: boolean
    maxAgeInDays?: number
    signal?: AbortSignal
  }
): Promise<AbuseSubnetResult> => {
  if (!info.isPublic) {
    return { error: `${info.scope} - not checked`, skipped: true }
  }
  const minimumPrefix = info.version === 4 ? 24 : 64
  if (!paidPlan && info.prefix < minimumPrefix) {
    const maximumPrefix = info.version === 4 ? 32 : 128
    return {
      error: `Free AbuseIPDB block checks support IPv${info.version} /${minimumPrefix} to /${maximumPrefix} only. Enable the Paid plan next to the AbuseIPDB API key in Options to let the API validate larger blocks.`,
      skipped: true
    }
  }
  const apiKey = await storage.get<string>("abuseIPDBApiKey")
  if (!apiKey?.trim()) {
    return { error: "Missing AbuseIPDB API key. Add it in SOCx Options." }
  }

  const age =
    typeof maxAgeInDays === "number" && Number.isFinite(maxAgeInDays)
      ? Math.min(365, Math.max(1, Math.round(maxAgeInDays)))
      : 30
  const url = new URL("https://api.abuseipdb.com/api/v2/check-block")
  url.searchParams.set("network", info.cidr)
  url.searchParams.set("maxAgeInDays", String(age))
  let block: { data: AbuseSubnetData } | null
  try {
    block = await fetchAPIAbuse(
      url.toString(),
      apiKey,
      `subnet-summary:${info.cidr}:${age}`,
      {
        mapResponse: summarizeAbuseSubnet,
        signal
      }
    )
  } catch (error) {
    signal?.throwIfAborted()
    return {
      error:
        error instanceof Error ? error.message : "AbuseIPDB block check failed"
    }
  }
  if (!block) return { error: "AbuseIPDB returned an empty subnet response." }

  const ip = info.firstUsableAddress
  const addressSample: NonNullable<AbuseSubnetResult["addressSample"]> = {
    ip,
    fields: []
  }
  try {
    const sample = await requestAbuseIP(ip, apiKey, false, signal)
    addressSample.fields = getAbuseNetworkFields(sample?.data)
  } catch {
    signal?.throwIfAborted()
    // The block verdict is still available if the optional IP lookup fails.
  }
  return { ...block, addressSample }
}

export const fetchAPIAbuse = <T = any>(
  url: string,
  apiKey: string,
  cacheKey = url,
  options: {
    mapResponse?: (payload: unknown) => T
    maxRetries?: number
    signal?: AbortSignal
  } = {}
): Promise<T | null> =>
  fetchProviderJson({
    provider: "AbuseIPDB",
    cacheKey,
    credential: apiKey,
    url,
    init: {
      method: "GET",
      headers: {
        Accept: "application/json",
        Key: apiKey
      }
    },
    counterName: "Abuse",
    ...options
  })

// ---------------- NVD ----------------

export const checkNvdCve = async (ioc: string): Promise<any | null> => {
  const cveId = ioc.trim().toUpperCase()
  if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) {
    throw new Error(`Invalid CVE identifier: ${ioc}`)
  }

  const apiKey = (await storage.get<string>("nvdApiKey"))?.trim()
  const url = new URL("https://services.nvd.nist.gov/rest/json/cves/2.0")
  url.searchParams.set("cveIds", cveId)

  const headers: Record<string, string> = { Accept: "application/json" }
  if (apiKey) headers.apiKey = apiKey

  const payload = await fetchProviderJson<any>({
    provider: "NVD",
    cacheKey: `cve:${cveId}`,
    credential: apiKey,
    url: url.toString(),
    init: { method: "GET", headers },
    counterName: "NVD",
    minimumIntervalMs: apiKey ? 1_000 : 6_500
  })

  return payload?.vulnerabilities?.length ? payload : null
}

// ---------------- IPAPI ----------------

export const checkIpapi = async (
  ioc: string,
  signal?: AbortSignal
): Promise<any> => {
  const apiKey = (await storage.get<string>(IPAPI_API_KEY))?.trim()
  const url = "https://api.ipapi.is/"
  const payload = apiKey
    ? await fetchIpapi(url, `ip:${ioc}:authenticated`, signal, apiKey, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ q: ioc, key: apiKey })
      })
    : await fetchIpapi(
        `${url}?q=${encodeURIComponent(ioc)}`,
        `ip:${ioc}:anonymous`,
        signal
      )
  if (payload?.error) {
    throw new Error(`IP-API error: ${payload.error}`)
  }
  return payload
}

const fetchIpapi = (
  url: string,
  cacheKey: string,
  signal?: AbortSignal,
  credential?: string,
  init: RequestInit = {
    method: "GET",
    headers: { Accept: "application/json" }
  }
): Promise<any> =>
  fetchProviderJson({
    provider: "IPAPI",
    cacheKey,
    credential,
    signal,
    url,
    init,
    counterName: "IPAPI"
  })

// ---------------- IPINFO ----------------

export const checkIpinfo = async (
  ioc: string,
  signal?: AbortSignal
): Promise<any> => {
  const apiKey = (await storage.get<string>(IPINFO_API_KEY))?.trim()
  if (!apiKey) {
    throw new Error("IPinfo API token not found.")
  }

  const fetchIpinfoEndpoint = (endpoint: "lookup" | "lite") =>
    fetchProviderJson<any>({
      provider: "IPinfo",
      cacheKey: `ip:${ioc}:${endpoint}`,
      credential: apiKey,
      signal,
      url: `https://api.ipinfo.io/${endpoint}/${encodeURIComponent(ioc)}`,
      init: {
        method: "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${apiKey}`
        }
      },
      counterName: "IPINFO"
    })

  const fingerprint = await digestApiKey(apiKey)
  const savedEndpoint = await storage.get<{
    fingerprint: string
    endpoint: "lite"
  }>(IPINFO_ENDPOINT_KEY)
  let payload: any
  if (
    savedEndpoint?.fingerprint === fingerprint &&
    savedEndpoint.endpoint === "lite"
  ) {
    payload = await fetchIpinfoEndpoint("lite")
  } else {
    try {
      payload = await fetchIpinfoEndpoint("lookup")
    } catch (error) {
      if (
        error instanceof ApiRequestError &&
        (error.status === 403 || error.status === 404)
      ) {
        payload = await fetchIpinfoEndpoint("lite")
        await storage.set(IPINFO_ENDPOINT_KEY, {
          fingerprint,
          endpoint: "lite"
        })
      } else {
        throw error
      }
    }
  }
  if (payload?.error) {
    const detail =
      payload.error?.message ?? payload.error?.title ?? payload.error
    throw new Error(`IPinfo error: ${String(detail)}`)
  }
  return payload
}

// ---------------- PROXYCHECK ----------------

export const checkProxyCheck = async (ioc: string): Promise<any> => {
  const apiKey = await storage.get<string>("proxyCheckApiKey")
  if (!apiKey) {
    throw new Error("ProxyCheck API key not found.")
  }

  const params = new URLSearchParams({
    key: apiKey,
    vpn: "1",
    risk: "1",
    asn: "1",
    port: "1",
    seen: "1"
  })

  const url = `https://proxycheck.io/v3/${encodeURIComponent(ioc)}?${params.toString()}`
  return fetchProxyCheck(url, `ip:${ioc}`, apiKey)
}

const fetchProxyCheck = (
  url: string,
  cacheKey: string,
  credential: string
): Promise<any> =>
  fetchProviderJson({
    provider: "ProxyCheck",
    cacheKey,
    credential,
    url,
    init: {
      method: "GET",
      headers: { Accept: "application/json" }
    },
    counterName: "PROXYCHECK"
  })

// ---------------- COUNTERS ----------------

const getTodayDate = (): string => {
  const today = new Date()
  return today.toISOString().split("T")[0]
}

const incrementDailyCounter = async (apiName: string) => {
  await cleanOldCounters(apiName)

  const today = getTodayDate()
  const key = `${apiName}_${today}`
  const current = (await storage.get<number>(key)) || 0

  await storage.set(key, current + 1)
}

const cleanOldCounters = async (
  apiName: string,
  daysToKeep = 2
): Promise<void> => {
  const all = await storage.getAll()
  const now = Date.now()
  const threshold = daysToKeep * 86400000

  const keysToRemove: string[] = []

  for (const key in all) {
    if (key.startsWith(`${apiName}_`)) {
      const dateStr = key.slice(apiName.length + 1)
      const date = new Date(dateStr)
      if (isNaN(date.getTime()) || now - date.getTime() > threshold) {
        keysToRemove.push(key)
      }
    }
  }

  if (keysToRemove.length > 0) {
    await Promise.all(keysToRemove.map((key) => storage.remove(key)))
  }
}

export const getDailyCounters = async (): Promise<{
  [key: string]: number
}> => {
  const today = getTodayDate()
  const keys = [
    `VT_${today}`,
    `Abuse_${today}`,
    `NVD_${today}`,
    `IPAPI_${today}`,
    `IPINFO_${today}`,
    `PROXYCHECK_${today}`
  ]

  const counters = await Promise.all(keys.map((k) => storage.get<number>(k)))
  return {
    [keys[0]]: counters[0] || 0,
    [keys[1]]: counters[1] || 0,
    [keys[2]]: counters[2] || 0,
    [keys[3]]: counters[3] || 0,
    [keys[4]]: counters[4] || 0,
    [keys[5]]: counters[5] || 0
  }
}

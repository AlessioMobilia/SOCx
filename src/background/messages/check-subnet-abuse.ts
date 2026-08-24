import type { PlasmoMessaging } from "@plasmohq/messaging"
import { Storage } from "@plasmohq/storage"

import {
  checkAbuseIPDB,
  checkAbuseIPDBSubnet,
  checkIpapi,
  checkIpinfo
} from "../../utility/api"
import { calculateIPNetwork } from "../../utility/ipCalculator"
import {
  IPAPI_ENABLED_KEY,
  IPINFO_API_KEY,
  IPINFO_ENABLED_KEY,
  resolveIpapiPreference,
  resolveIpinfoPreference
} from "../../utility/ipEnrichment"
import type { NormalizedSubnet } from "../../utility/utils"
import {
  extractIPAddresses,
  normalizeSubnet,
  showNotification,
  uniqueStrings
} from "../../utility/utils"

const storage = new Storage({ area: "local" })

type RequestBody = {
  subnets: string[]
  ips?: string[]
  maxAgeInDays?: number
  allowLargerSubnets?: boolean
  includeIpapi?: boolean
  includeIpinfo?: boolean
}

type SubnetCheckPayload = {
  data?: any
  reportedCount?: number
  error?: string
  isPrivate?: boolean
  skipped?: boolean
  ipDetails?: any
}

type IPCheckPayload = {
  data?: any
  Ipapi?: any
  IPinfo?: any
  error?: string
  isPrivate?: boolean
  skipped?: boolean
}

type ResponseBody = {
  results: Record<string, SubnetCheckPayload>
  ipResults: Record<string, IPCheckPayload>
  error?: string
}

const handler: PlasmoMessaging.MessageHandler<
  RequestBody,
  ResponseBody
> = async (req, res) => {
  try {
    const {
      subnets,
      ips,
      maxAgeInDays,
      allowLargerSubnets,
      includeIpapi,
      includeIpinfo
    } = req.body ?? {}
    const incomingSubnets = Array.isArray(subnets) ? uniqueStrings(subnets) : []
    const extractedIps = Array.isArray(ips)
      ? extractIPAddresses(ips.join("\n"))
      : { ipv4: [], ipv6: [] }
    const incomingIps = uniqueStrings([
      ...extractedIps.ipv4,
      ...extractedIps.ipv6
    ])

    const abuseIPDBApiKey = await storage.get<string>("abuseIPDBApiKey")
    const ipinfoApiKey = await storage.get<string>(IPINFO_API_KEY)
    const effectiveIpapi =
      typeof includeIpapi === "boolean"
        ? includeIpapi
        : resolveIpapiPreference(await storage.get(IPAPI_ENABLED_KEY))
    const effectiveIpinfo =
      typeof includeIpinfo === "boolean"
        ? includeIpinfo
        : resolveIpinfoPreference(
            await storage.get(IPINFO_ENABLED_KEY),
            Boolean(ipinfoApiKey?.trim())
          )
    const hasPaidPlan =
      allowLargerSubnets === true ||
      (await storage.get<boolean>("abuseIPDBPaidPlan")) === true
    if (!abuseIPDBApiKey) {
      showNotification(
        "Warning",
        "Missing AbuseIPDB key. Enabled IP enrichment providers will still run."
      )
    }

    if (incomingSubnets.length === 0 && incomingIps.length === 0) {
      return res.send({ results: {}, ipResults: {} })
    }

    const sanitizedMaxAge =
      typeof maxAgeInDays === "number"
        ? Math.min(Math.max(Math.round(maxAgeInDays), 1), 365)
        : undefined
    const normalizedEntries: NormalizedSubnet[] = incomingSubnets
      .map((value) =>
        typeof value === "string" ? normalizeSubnet(value) : null
      )
      .filter((value): value is NormalizedSubnet => Boolean(value))

    const seen = new Set<string>()
    const uniqueNormalized = normalizedEntries.filter((entry) => {
      if (seen.has(entry.subnet)) {
        return false
      }
      seen.add(entry.subnet)
      return true
    })

    if (uniqueNormalized.length === 0) {
      if (incomingIps.length === 0) {
        return res.send({ results: {}, ipResults: {} })
      }
    }

    const results: Record<string, SubnetCheckPayload> = {}
    const ipResults: Record<string, IPCheckPayload> = {}

    for (const entry of uniqueNormalized) {
      const baseAddress = entry.subnet.split("/")[0] ?? ""
      const networkInfo = calculateIPNetwork(baseAddress, entry.prefix)
      if (!networkInfo?.isPublic) {
        results[entry.subnet] = {
          error: `${networkInfo?.scope ?? "Non-public subnet"} - not checked`,
          reportedCount: 0,
          isPrivate: true,
          skipped: true
        }
        continue
      }

      if (!abuseIPDBApiKey) {
        results[entry.subnet] = {
          error: "Missing AbuseIPDB API key. Add it in SOCx Options."
        }
        continue
      }

      if (!hasPaidPlan && entry.version === 4 && entry.prefix < 24) {
        results[entry.subnet] = {
          error:
            "Free AbuseIPDB block checks support IPv4 /24 to /32 only. Enable the Paid plan next to the AbuseIPDB API key in Options to let the API validate larger blocks.",
          reportedCount: 0,
          skipped: true
        }
        continue
      }

      if (!hasPaidPlan && entry.version === 6 && entry.prefix < 64) {
        results[entry.subnet] = {
          error:
            "Free AbuseIPDB block checks support IPv6 /64 to /128 only. Enable the Paid plan next to the AbuseIPDB API key in Options to let the API validate larger blocks.",
          reportedCount: 0,
          skipped: true
        }
        continue
      }

      try {
        const data = await checkAbuseIPDBSubnet(entry.subnet, {
          maxAgeInDays: sanitizedMaxAge
        })
        const reported = Array.isArray(data?.data?.reportedAddress)
          ? data.data.reportedAddress.length
          : 0
        let ipDetails: any = null
        const isp = data?.data?.isp ?? data?.data?.reportedAddress?.[0]?.isp
        if (!isp) {
          const candidateIp =
            data?.data?.reportedAddress?.[0]?.ipAddress ??
            data?.data?.minAddress ??
            baseAddress
          if (candidateIp) {
            try {
              ipDetails = await checkAbuseIPDB(candidateIp)
            } catch (err) {
              console.warn("Fallback IP detail lookup failed:", err)
            }
          }
        }
        results[entry.subnet] = {
          data,
          reportedCount: reported,
          ipDetails
        }
      } catch (error) {
        console.warn("AbuseIPDB subnet check failed:", error)
        results[entry.subnet] = {
          error: error instanceof Error ? error.message : String(error)
        }
      }
    }

    for (const ip of incomingIps) {
      const info = calculateIPNetwork(ip, ip.includes(":") ? 128 : 32)
      if (!info?.isPublic) {
        ipResults[ip] = {
          error: `${info?.scope ?? "Non-public address"} - not checked`,
          isPrivate: true,
          skipped: true
        }
        continue
      }

      const payload: IPCheckPayload = {}
      const tasks: Promise<void>[] = []

      if (abuseIPDBApiKey) {
        tasks.push(
          checkAbuseIPDB(ip)
            .then((data) => {
              payload.data = data
            })
            .catch((error) => {
              console.warn("AbuseIPDB IP check failed:", error)
              payload.error =
                error instanceof Error ? error.message : String(error)
            })
        )
      } else {
        payload.error = "Missing AbuseIPDB API key. Add it in SOCx Options."
      }

      if (effectiveIpapi) {
        tasks.push(
          checkIpapi(ip)
            .then((data) => {
              payload.Ipapi = data
            })
            .catch((error) => {
              console.warn("IP-API check failed:", error)
              payload.Ipapi = {
                error: error instanceof Error ? error.message : String(error)
              }
            })
        )
      }

      if (effectiveIpinfo) {
        if (!ipinfoApiKey?.trim()) {
          payload.IPinfo = { error: "Missing IPinfo API token" }
        } else {
          tasks.push(
            checkIpinfo(ip)
              .then((data) => {
                payload.IPinfo = data
              })
              .catch((error) => {
                console.warn("IPinfo check failed:", error)
                payload.IPinfo = {
                  error: error instanceof Error ? error.message : String(error)
                }
              })
          )
        }
      }

      await Promise.all(tasks)
      ipResults[ip] = payload
    }

    res.send({ results, ipResults })
  } catch (error) {
    console.error("check-subnet-abuse handler crashed:", error)
    res.send({
      results: {},
      ipResults: {},
      error: "Unable to complete the IP intelligence check."
    })
  }
}

export default handler

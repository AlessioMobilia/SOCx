import type { PlasmoMessaging } from "@plasmohq/messaging"
import { Storage } from "@plasmohq/storage"

import type { AbuseSubnetResult } from "../../utility/abuseSubnet"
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
  includeIpapi?: boolean
  includeIpinfo?: boolean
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
  results: Record<string, AbuseSubnetResult>
  ipResults: Record<string, IPCheckPayload>
  error?: string
}

const handler: PlasmoMessaging.MessageHandler<
  RequestBody,
  ResponseBody
> = async (req, res) => {
  try {
    const { subnets, ips, maxAgeInDays, includeIpapi, includeIpinfo } =
      req.body ?? {}
    const incomingSubnets = Array.isArray(subnets) ? uniqueStrings(subnets) : []
    const extractedIps = Array.isArray(ips)
      ? extractIPAddresses(uniqueStrings(ips).join("\n"))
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

    const results: Record<string, AbuseSubnetResult> = {}
    const ipResults: Record<string, IPCheckPayload> = {}

    for (const entry of incomingSubnets.map(normalizeSubnet)) {
      if (!entry || results[entry.subnet]) continue
      const info = calculateIPNetwork(entry.subnet.split("/")[0], entry.prefix)
      if (!info) continue
      results[entry.subnet] = await checkAbuseIPDBSubnet(info, {
        paidPlan: hasPaidPlan,
        maxAgeInDays
      })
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

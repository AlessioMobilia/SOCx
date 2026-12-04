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
import type {
  SubnetCheckRequest,
  SubnetCheckResponse,
  SubnetIpResult
} from "../../utility/subnetCheck"
import {
  extractIPAddresses,
  normalizeSubnet,
  showNotification,
  uniqueStrings
} from "../../utility/utils"

const storage = new Storage({ area: "local" })

export const runSubnetCheck = async (
  body: SubnetCheckRequest | undefined,
  signal?: AbortSignal
): Promise<SubnetCheckResponse> => {
  try {
    const { subnets, ips, maxAgeInDays, includeIpapi, includeIpinfo } =
      body ?? {}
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
    signal?.throwIfAborted()
    if (!abuseIPDBApiKey) {
      showNotification(
        "Warning",
        "Missing AbuseIPDB key. Enabled IP enrichment providers will still run."
      )
    }

    if (incomingSubnets.length === 0 && incomingIps.length === 0) {
      return { results: {}, ipResults: {} }
    }

    const results: Record<string, AbuseSubnetResult> = {}
    const ipResults: Record<string, SubnetIpResult> = {}

    for (const entry of incomingSubnets.map(normalizeSubnet)) {
      signal?.throwIfAborted()
      if (!entry || results[entry.subnet]) continue
      const info = calculateIPNetwork(entry.subnet.split("/")[0], entry.prefix)
      if (!info) continue
      results[entry.subnet] = await checkAbuseIPDBSubnet(info, {
        paidPlan: hasPaidPlan,
        maxAgeInDays,
        signal
      })
    }

    for (const ip of incomingIps) {
      signal?.throwIfAborted()
      const info = calculateIPNetwork(ip, ip.includes(":") ? 128 : 32)
      if (!info?.isPublic) {
        ipResults[ip] = {
          error: `${info?.scope ?? "Non-public address"} - not checked`,
          isPrivate: true,
          skipped: true
        }
        continue
      }

      const payload: SubnetIpResult = {}
      const tasks: Promise<void>[] = []

      if (abuseIPDBApiKey) {
        tasks.push(
          checkAbuseIPDB(ip, true, signal)
            .then((data) => {
              payload.data = data
            })
            .catch((error) => {
              if (signal?.aborted) return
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
          checkIpapi(ip, signal)
            .then((data) => {
              payload.Ipapi = data
            })
            .catch((error) => {
              if (signal?.aborted) return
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
            checkIpinfo(ip, signal)
              .then((data) => {
                payload.IPinfo = data
              })
              .catch((error) => {
                if (signal?.aborted) return
                console.warn("IPinfo check failed:", error)
                payload.IPinfo = {
                  error: error instanceof Error ? error.message : String(error)
                }
              })
          )
        }
      }

      await Promise.all(tasks)
      signal?.throwIfAborted()
      ipResults[ip] = payload
    }

    return { results, ipResults }
  } catch (error) {
    signal?.throwIfAborted()
    console.error("check-subnet-abuse handler crashed:", error)
    return {
      results: {},
      ipResults: {},
      error: "Unable to complete the IP intelligence check."
    }
  }
}

const handler: PlasmoMessaging.MessageHandler<
  SubnetCheckRequest,
  SubnetCheckResponse
> = async (req, res) => {
  res.send(await runSubnetCheck(req.body))
}

export default handler

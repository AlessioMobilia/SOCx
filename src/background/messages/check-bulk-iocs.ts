// src/background/messages/check-bulk-iocs.ts
import type { PlasmoMessaging } from "@plasmohq/messaging"
import { Storage } from "@plasmohq/storage"

import {
  checkAbuseIPDB,
  checkAbuseIPDBSubnet,
  checkIpapi,
  checkIpinfo,
  checkNvdCve,
  checkProxyCheck,
  checkVirusTotal
} from "../../utility/api"
import { calculateIPNetwork } from "../../utility/ipCalculator"
import {
  IPAPI_API_KEY,
  IPINFO_API_KEY,
  IPINFO_ENABLED_KEY,
  resolveAutomaticIpapiPreference,
  resolveIpinfoPreference
} from "../../utility/ipEnrichment"
import {
  identifyIOC,
  normalizeSubnet,
  showNotification,
  uniqueStrings
} from "../../utility/utils"

console.log("[Plasmo] check-bulk-iocs handler loaded")

const storage = new Storage({ area: "local" })
const handler: PlasmoMessaging.MessageHandler = async (req, res) => {
  try {
    console.log("[Plasmo] check-bulk-iocs handler triggered")

    const {
      iocList,
      services,
      includeIpapi,
      includeIpinfo,
      includeProxyCheck
    } = req.body ?? {}
    const enabledServices = new Set(Array.isArray(services) ? services : [])
    const normalizedList = Array.isArray(iocList) ? uniqueStrings(iocList) : []
    if (normalizedList.length === 0) {
      return res.send({ results: {} })
    }
    const results: Record<string, any> = Object.create(null)

    const virusTotalApiKey = await storage.get<string>("virusTotalApiKey")
    const abuseIPDBApiKey = await storage.get<string>("abuseIPDBApiKey")
    const abuseIPDBPaidPlan =
      (await storage.get<boolean>("abuseIPDBPaidPlan")) === true
    const ipapiApiKey = await storage.get<string>(IPAPI_API_KEY)
    const ipapiBulk = resolveAutomaticIpapiPreference(
      await storage.get<boolean>("bulkIpapiEnabled"),
      Boolean(ipapiApiKey?.trim())
    )
    const ipinfoApiKey = await storage.get<string>(IPINFO_API_KEY)
    const ipinfoGlobal = resolveIpinfoPreference(
      await storage.get<boolean>(IPINFO_ENABLED_KEY),
      Boolean(ipinfoApiKey?.trim())
    )
    const proxyCheckApiKey = await storage.get<string>("proxyCheckApiKey")
    const proxyCheckGlobal =
      (await storage.get<boolean>("proxyCheckEnabled")) === true
    const effectiveIpapi =
      typeof includeIpapi === "boolean" ? includeIpapi : ipapiBulk
    const effectiveIpinfo =
      typeof includeIpinfo === "boolean" ? includeIpinfo : ipinfoGlobal
    const effectiveProxyCheck =
      typeof includeProxyCheck === "boolean"
        ? includeProxyCheck
        : proxyCheckGlobal

    const vtTasks: Promise<void>[] = []
    let warnedPrivateIp = false

    for (const ioc of normalizedList) {
      const detectedType = identifyIOC(ioc)
      const ipInfo =
        detectedType === "IP"
          ? calculateIPNetwork(ioc, ioc.includes(":") ? 128 : 32)
          : null
      const type = ipInfo && !ipInfo.isPublic ? "Private IP" : detectedType
      const result: Record<string, any> = {}

      if (!type) {
        result.error = "Unable to identify IOC type"
        results[ioc] = result
        continue
      }

      if (type === "Private IP" && !warnedPrivateIp) {
        showNotification(
          "Warning",
          "Skipping non-public IP address in bulk check."
        )
        warnedPrivateIp = true
      }

      if (enabledServices.has("AbuseIPDB") && type === "IP") {
        if (!abuseIPDBApiKey) {
          result.AbuseIPDB = { error: "Missing AbuseIPDB API key" }
        } else {
          try {
            result.AbuseIPDB = await checkAbuseIPDB(ioc)
          } catch (err) {
            console.warn("AbuseIPDB error:", err)
            result.AbuseIPDB = { error: "Fetch failed" }
          }
        }
      }

      if (type === "IP" && effectiveIpapi) {
        try {
          result.Ipapi = await checkIpapi(ioc)
        } catch (err) {
          console.warn("IP-API error:", err)
          result.Ipapi = {
            error: err instanceof Error ? err.message : "Fetch failed"
          }
        }
      }

      if (type === "IP" && effectiveIpinfo) {
        if (!ipinfoApiKey?.trim()) {
          result.IPinfo = { error: "Missing IPinfo API token" }
        } else {
          try {
            result.IPinfo = await checkIpinfo(ioc)
          } catch (err) {
            console.warn("IPinfo error:", err)
            result.IPinfo = {
              error: err instanceof Error ? err.message : "Fetch failed"
            }
          }
        }
      }

      if (type === "IP" && effectiveProxyCheck) {
        if (!proxyCheckApiKey) {
          result.ProxyCheck = { error: "Missing ProxyCheck API key" }
        } else {
          try {
            result.ProxyCheck = await checkProxyCheck(ioc)
          } catch (err) {
            console.warn("ProxyCheck error:", err)
            result.ProxyCheck = {
              error: err instanceof Error ? err.message : "Fetch failed"
            }
          }
        }
      }

      if (enabledServices.has("AbuseIPDB") && type === "Subnet") {
        const subnet = normalizeSubnet(ioc)
        const baseAddress = subnet?.subnet.split("/")[0] ?? ""
        const networkInfo = subnet
          ? calculateIPNetwork(baseAddress, subnet.prefix)
          : null

        result.AbuseIPDB = networkInfo
          ? await checkAbuseIPDBSubnet(networkInfo, {
              paidPlan: abuseIPDBPaidPlan
            })
          : { error: "Invalid subnet" }
      }

      if (
        enabledServices.has("VirusTotal") &&
        ["IP", "Domain", "URL", "Hash"].includes(type)
      ) {
        const vtTask = (async () => {
          if (!virusTotalApiKey) {
            result.VirusTotal = { error: "Missing VirusTotal API key" }
            return
          }
          try {
            const vtData = await checkVirusTotal(ioc, type)
            result.VirusTotal = vtData ?? {
              error: "Not found on VirusTotal",
              ioc
            }
          } catch (err) {
            console.warn("VirusTotal error:", err)
            result.VirusTotal = { error: "Fetch failed" }
          }
        })()
        vtTasks.push(vtTask)
      }

      if (enabledServices.has("NVD") && type === "CVE") {
        try {
          const nvdData = await checkNvdCve(ioc)
          result.NVD = nvdData ?? { error: "CVE not found in the NVD" }
        } catch (err) {
          console.warn("NVD error:", err)
          result.NVD = {
            error: err instanceof Error ? err.message : "Fetch failed"
          }
        }
      }

      results[ioc] = result
    }

    await Promise.all(vtTasks)

    res.send({ results })
  } catch (err) {
    console.error("check-bulk-iocs handler crashed:", err)
    res.send({ results: {}, error: true })
  }
}

export default handler

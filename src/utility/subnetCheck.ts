import type { AbuseSubnetResult } from "./abuseSubnet"

export const SUBNET_CHECK_PORT = "socx-subnet-check"

export type SubnetCheckRequest = {
  subnets: string[]
  ips?: string[]
  maxAgeInDays?: number
  includeIpapi?: boolean
  includeIpinfo?: boolean
}

export type SubnetIpResult = {
  data?: any
  Ipapi?: any
  IPinfo?: any
  error?: string
  isPrivate?: boolean
  skipped?: boolean
}

export type SubnetCheckResponse = {
  results: Record<string, AbuseSubnetResult>
  ipResults: Record<string, SubnetIpResult>
  error?: string
}

/** Disconnecting the port also cancels background work when the tab closes. */
export const requestSubnetCheck = (
  body: SubnetCheckRequest,
  signal: AbortSignal
): Promise<SubnetCheckResponse> =>
  new Promise((resolve, reject) => {
    signal.throwIfAborted()
    const port = chrome.runtime.connect({ name: SUBNET_CHECK_PORT })
    const cleanup = () => {
      signal.removeEventListener("abort", onAbort)
      port.onMessage.removeListener(onMessage)
      port.onDisconnect.removeListener(onDisconnect)
      port.disconnect()
    }
    const onMessage = (result: SubnetCheckResponse) => {
      cleanup()
      resolve(result)
    }
    const onAbort = () => {
      cleanup()
      reject(signal.reason)
    }
    const onDisconnect = () => {
      const message = chrome.runtime.lastError?.message
      cleanup()
      reject(new Error(message ?? "IP intelligence connection closed"))
    }
    port.onMessage.addListener(onMessage)
    port.onDisconnect.addListener(onDisconnect)
    signal.addEventListener("abort", onAbort, { once: true })
    try {
      port.postMessage(body)
    } catch (error) {
      cleanup()
      reject(error)
    }
  })

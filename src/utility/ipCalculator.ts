import {
  extractIPAddresses,
  IPV4_ADDRESS_SOURCE,
  IPV6_REGEX_SOURCE,
  refang
} from "./utils"

export type IPVersion = 4 | 6

export type IPNetworkInfo = {
  inputAddress: string
  version: IPVersion
  prefix: number
  cidr: string
  networkAddress: string
  broadcastAddress: string | null
  subnetMask: string
  wildcardMask: string | null
  firstAddress: string
  lastAddress: string
  firstUsableAddress: string
  lastUsableAddress: string
  totalAddresses: bigint
  usableAddresses: bigint
  hostBits: number
  hostIdentifier: string
  ipClass: string
  scope: string
  isPublic: boolean
  binaryAddress: string | null
  binaryMask: string | null
  expandedAddress: string | null
  hexadecimalAddress: string
}

export type ExtractedNetworkTarget = {
  address: string
  prefix: number
  explicitPrefix: boolean
}

/** Keeps CIDR base addresses out of the standalone-IP result surface. */
export const filterStandaloneIpMembers = (
  members: string[],
  standaloneIps: ReadonlySet<string>
): string[] => members.filter((member) => standaloneIps.has(member))

const IPV4_BITS = 32n
const IPV6_BITS = 128n
const IPV4_MAX = (1n << IPV4_BITS) - 1n
const IPV6_MAX = (1n << IPV6_BITS) - 1n

const inRange = (
  value: bigint,
  network: bigint,
  prefix: number,
  bits: bigint
): boolean => {
  const hostBits = bits - BigInt(prefix)
  const mask =
    hostBits === bits ? 0n : ((1n << bits) - 1n) ^ ((1n << hostBits) - 1n)
  return (value & mask) === network
}

const parseIPv4 = (input: string): bigint | null => {
  const parts = input.trim().split(".")
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part))) {
    return null
  }

  const octets = parts.map(Number)
  if (octets.some((part) => part < 0 || part > 255)) {
    return null
  }

  return octets.reduce((value, octet) => (value << 8n) | BigInt(octet), 0n)
}

const formatIPv4 = (value: bigint): string =>
  [24n, 16n, 8n, 0n].map((shift) => Number((value >> shift) & 0xffn)).join(".")

const parseIPv6 = (input: string): bigint | null => {
  const withoutZone = input.trim().toLowerCase().split("%")[0]
  if (!withoutZone || withoutZone.split("::").length > 2) {
    return null
  }

  const expandSection = (section: string): number[] | null => {
    if (!section) return []
    const result: number[] = []
    for (const segment of section.split(":")) {
      if (segment.includes(".")) {
        const ipv4 = parseIPv4(segment)
        if (ipv4 === null) return null
        result.push(Number((ipv4 >> 16n) & 0xffffn), Number(ipv4 & 0xffffn))
        continue
      }
      if (!/^[0-9a-f]{1,4}$/i.test(segment)) return null
      result.push(Number.parseInt(segment, 16))
    }
    return result
  }

  const [leftText = "", rightText = ""] = withoutZone.split("::")
  const left = expandSection(leftText)
  const right = expandSection(rightText)
  if (!left || !right) return null

  const hasCompression = withoutZone.includes("::")
  const missing = 8 - left.length - right.length
  if ((!hasCompression && missing !== 0) || (hasCompression && missing < 1)) {
    return null
  }

  const hextets = [...left, ...Array(missing).fill(0), ...right]
  if (hextets.length !== 8) return null
  return hextets.reduce((value, hextet) => (value << 16n) | BigInt(hextet), 0n)
}

const expandedIPv6 = (value: bigint): string =>
  Array.from({ length: 8 }, (_, index) => {
    const shift = BigInt(7 - index) * 16n
    return ((value >> shift) & 0xffffn).toString(16).padStart(4, "0")
  }).join(":")

const formatIPv6 = (value: bigint): string => {
  const parts = expandedIPv6(value)
    .split(":")
    .map((part) => part.replace(/^0+(?=.)/, ""))
  let bestStart = -1
  let bestLength = 0

  for (let start = 0; start < parts.length; start += 1) {
    if (parts[start] !== "0") continue
    let end = start
    while (end < parts.length && parts[end] === "0") end += 1
    if (end - start > bestLength && end - start >= 2) {
      bestStart = start
      bestLength = end - start
    }
    start = end - 1
  }

  if (bestStart < 0) return parts.join(":")
  const left = parts.slice(0, bestStart).join(":")
  const right = parts.slice(bestStart + bestLength).join(":")
  return `${left}::${right}`
}

const formatBinaryIPv4 = (value: bigint): string =>
  [24n, 16n, 8n, 0n]
    .map((shift) =>
      Number((value >> shift) & 0xffn)
        .toString(2)
        .padStart(8, "0")
    )
    .join(".")

const describeIPv4Class = (value: bigint): string => {
  const first = Number((value >> 24n) & 0xffn)
  if (first === 0) return "Class A (reserved)"
  if (first >= 1 && first <= 126) return "Class A (legacy)"
  if (first === 127) return "Class A (loopback reserved)"
  if (first >= 128 && first <= 191) return "Class B (legacy)"
  if (first >= 192 && first <= 223) return "Class C (legacy)"
  if (first >= 224 && first <= 239) return "Class D (multicast)"
  if (first >= 240) return "Class E (reserved)"
  return "Reserved"
}

const describeIPv4Scope = (
  value: bigint
): { scope: string; isPublic: boolean } => {
  const ranges: Array<[string, string, number]> = [
    ["Unspecified / current network", "0.0.0.0", 8],
    ["Private (RFC 1918)", "10.0.0.0", 8],
    ["Shared address space / CGNAT", "100.64.0.0", 10],
    ["Loopback", "127.0.0.0", 8],
    ["Link-local", "169.254.0.0", 16],
    ["Private (RFC 1918)", "172.16.0.0", 12],
    ["IETF protocol assignment", "192.0.0.0", 24],
    ["Documentation (TEST-NET-1)", "192.0.2.0", 24],
    ["Private (RFC 1918)", "192.168.0.0", 16],
    ["Deprecated 6to4 relay anycast", "192.88.99.0", 24],
    ["Benchmark testing", "198.18.0.0", 15],
    ["Documentation (TEST-NET-2)", "198.51.100.0", 24],
    ["Documentation (TEST-NET-3)", "203.0.113.0", 24],
    ["Multicast", "224.0.0.0", 4],
    ["Reserved / limited broadcast", "240.0.0.0", 4]
  ]

  for (const [scope, networkText, prefix] of ranges) {
    const network = parseIPv4(networkText)!
    if (inRange(value, network, prefix, IPV4_BITS)) {
      return { scope, isPublic: false }
    }
  }
  return { scope: "Global unicast (public)", isPublic: true }
}

const describeIPv6Scope = (
  value: bigint
): { scope: string; isPublic: boolean } => {
  if (value === 0n) return { scope: "Unspecified", isPublic: false }
  if (value === 1n) return { scope: "Loopback", isPublic: false }

  const ranges: Array<[string, string, number, boolean]> = [
    ["IPv4-mapped IPv6", "::ffff:0:0", 96, false],
    ["IPv4/IPv6 translation", "64:ff9b::", 96, true],
    ["Local-use translation", "64:ff9b:1::", 48, false],
    ["Discard-only", "100::", 64, false],
    ["Benchmark testing", "2001:2::", 48, false],
    ["Documentation", "2001:db8::", 32, false],
    ["ORCHIDv2", "2001:20::", 28, false],
    ["Deprecated 6to4", "2002::", 16, false],
    ["Unique local", "fc00::", 7, false],
    ["Link-local", "fe80::", 10, false],
    ["Multicast", "ff00::", 8, false]
  ]

  for (const [scope, networkText, prefix, isPublic] of ranges) {
    const network = parseIPv6(networkText)!
    if (inRange(value, network, prefix, IPV6_BITS)) {
      return { scope, isPublic }
    }
  }

  const globalNetwork = parseIPv6("2000::")!
  if (inRange(value, globalNetwork, 3, IPV6_BITS)) {
    return { scope: "Global unicast (public)", isPublic: true }
  }
  return { scope: "Reserved / special-use", isPublic: false }
}

export const calculateIPNetwork = (
  address: string,
  prefix: number
): IPNetworkInfo | null => {
  const version: IPVersion = address.includes(":") ? 6 : 4
  const bits = version === 4 ? IPV4_BITS : IPV6_BITS
  const maxPrefix = Number(bits)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) return null

  const value = version === 4 ? parseIPv4(address) : parseIPv6(address)
  if (value === null) return null

  const max = version === 4 ? IPV4_MAX : IPV6_MAX
  const hostBits = maxPrefix - prefix
  const hostMask = hostBits === maxPrefix ? max : (1n << BigInt(hostBits)) - 1n
  const mask = max ^ hostMask
  const network = value & mask
  const last = network | hostMask
  const total = 1n << BigInt(hostBits)
  const format = version === 4 ? formatIPv4 : formatIPv6

  let firstUsable = network
  let lastUsable = last
  let usable = total
  if (version === 4 && prefix <= 30) {
    firstUsable = network + 1n
    lastUsable = last - 1n
    usable = total - 2n
  }

  const scopeInfo =
    version === 4 ? describeIPv4Scope(value) : describeIPv6Scope(value)

  return {
    inputAddress: format(value),
    version,
    prefix,
    cidr: `${format(network)}/${prefix}`,
    networkAddress: format(network),
    broadcastAddress: version === 4 ? format(last) : null,
    subnetMask: version === 4 ? formatIPv4(mask) : expandedIPv6(mask),
    wildcardMask: version === 4 ? formatIPv4(hostMask) : null,
    firstAddress: format(network),
    lastAddress: format(last),
    firstUsableAddress: format(firstUsable),
    lastUsableAddress: format(lastUsable),
    totalAddresses: total,
    usableAddresses: usable,
    hostBits,
    hostIdentifier:
      version === 4
        ? formatIPv4(value & hostMask)
        : `0x${(value & hostMask).toString(16)}`,
    ipClass:
      version === 4
        ? describeIPv4Class(value)
        : "Not applicable (classless IPv6)",
    scope: scopeInfo.scope,
    isPublic: scopeInfo.isPublic,
    binaryAddress: version === 4 ? formatBinaryIPv4(value) : null,
    binaryMask: version === 4 ? formatBinaryIPv4(mask) : null,
    expandedAddress: version === 6 ? expandedIPv6(value) : null,
    hexadecimalAddress: `0x${value.toString(16).padStart(maxPrefix / 4, "0")}`
  }
}

export const extractNetworkTargets = (
  text: string,
  defaultIPv4Prefix: number,
  defaultIPv6Prefix: number
): ExtractedNetworkTarget[] => {
  let remaining = refang(typeof text === "string" ? text : "")
  const targets: ExtractedNetworkTarget[] = []
  const cidrPatterns = [
    new RegExp(`${IPV4_ADDRESS_SOURCE}\\s*\\/\\s*(?:3[0-2]|[12]?\\d)`, "gi"),
    new RegExp(
      `${IPV6_REGEX_SOURCE}\\s*\\/\\s*(?:12[0-8]|1[01]?\\d|\\d?\\d)`,
      "gi"
    )
  ]

  for (const pattern of cidrPatterns) {
    remaining = remaining.replace(pattern, (match) => {
      const [rawAddress, rawPrefix] = match.replace(/\s+/g, "").split("/")
      const info = calculateIPNetwork(rawAddress, Number(rawPrefix))
      if (info) {
        targets.push({
          address: info.inputAddress,
          prefix: info.prefix,
          explicitPrefix: true
        })
      }
      return " ".repeat(match.length)
    })
  }

  const ips = extractIPAddresses(remaining)
  targets.push(
    ...ips.ipv4.map((address) => ({
      address,
      prefix: defaultIPv4Prefix,
      explicitPrefix: false
    })),
    ...ips.ipv6.map((address) => ({
      address,
      prefix: defaultIPv6Prefix,
      explicitPrefix: false
    }))
  )

  const seen = new Set<string>()
  return targets.filter((target) => {
    const key = `${target.address}/${target.prefix}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

export const formatBigInt = (value: bigint): string =>
  value.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",")

export const formatIPNetworkInfo = (
  info: IPNetworkInfo,
  memberAddresses: string[] = []
): string => {
  const lines = [
    `## ${info.cidr}`,
    `IP version: IPv${info.version}`,
    `Scope: ${info.scope}`,
    `Class: ${info.ipClass}`,
    `Network: ${info.networkAddress}`,
    `Prefix: /${info.prefix}`,
    `Subnet mask: ${info.subnetMask}`
  ]

  if (memberAddresses.length === 0) {
    lines.splice(2, 0, `Input IP: ${info.inputAddress}`)
  }

  if (info.wildcardMask) lines.push(`Wildcard mask: ${info.wildcardMask}`)
  if (info.broadcastAddress) lines.push(`Broadcast: ${info.broadcastAddress}`)

  lines.push(
    `Full range: ${info.firstAddress} - ${info.lastAddress}`,
    `Usable range: ${info.firstUsableAddress} - ${info.lastUsableAddress}`,
    `Total addresses: ${formatBigInt(info.totalAddresses)}`,
    `Usable hosts: ${formatBigInt(info.usableAddresses)}`,
    `Host bits: ${info.hostBits}`,
    `Host identifier: ${info.hostIdentifier}`,
    `Hex address: ${info.hexadecimalAddress}`
  )

  if (info.expandedAddress)
    lines.push(`Expanded address: ${info.expandedAddress}`)
  if (info.binaryAddress) lines.push(`Binary address: ${info.binaryAddress}`)
  if (info.binaryMask) lines.push(`Binary mask: ${info.binaryMask}`)
  if (memberAddresses.length > 1) {
    lines.push(
      `Input members (${memberAddresses.length}): ${memberAddresses.join(", ")}`
    )
  }

  return lines.join("\n")
}

export type NetworkTargetListGroup = {
  subnet: string
  inputAddresses: string[]
}

/** Formats compact targets while preserving the subnet-to-input-IP relation. */
export const formatNetworkTargetList = (
  groups: NetworkTargetListGroup[]
): string => {
  const groupedAddresses = new Map<string, Set<string>>()
  for (const group of groups) {
    if (!group.subnet) continue
    const addresses = groupedAddresses.get(group.subnet) ?? new Set<string>()
    group.inputAddresses.filter(Boolean).forEach((address) => {
      addresses.add(address)
    })
    groupedAddresses.set(group.subnet, addresses)
  }

  return Array.from(groupedAddresses.entries())
    .map(([subnet, addressSet]) => {
      const addresses = Array.from(addressSet)
      return [
        `Subnet: ${subnet}`,
        "IPs:",
        ...(addresses.length > 0
          ? addresses.map((address) => `- ${address}`)
          : ["- None"])
      ].join("\n")
    })
    .join("\n\n")
}

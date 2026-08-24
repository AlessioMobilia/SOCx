export const IPAPI_ENABLED_KEY = "ipapiEnrichmentEnabled"
export const IPINFO_ENABLED_KEY = "ipinfoEnrichmentEnabled"
export const IPAPI_API_KEY = "ipapiApiKey"
export const IPINFO_API_KEY = "ipinfoApiKey"
export const IPINFO_ENDPOINT_KEY = "ipinfoResolvedEndpoint"

export const DEFAULT_IPAPI_ENABLED = true
export const DEFAULT_IPINFO_ENABLED = false

export const resolveIpapiPreference = (value: unknown): boolean =>
  typeof value === "boolean" ? value : DEFAULT_IPAPI_ENABLED

/** Automatic/background surfaces start IP-API only when a key is available. */
export const resolveAutomaticIpapiPreference = (
  value: unknown,
  hasApiKey: boolean
): boolean => (typeof value === "boolean" ? value : hasApiKey)

/** Surfaces without their own toggle require a key before enabling IP-API. */
export const resolveKeyedIpapiPreference = (
  value: unknown,
  hasApiKey: boolean
): boolean => hasApiKey && resolveIpapiPreference(value)

export const resolveIpinfoPreference = (
  value: unknown,
  hasApiKey: boolean
): boolean =>
  (typeof value === "boolean" ? value : DEFAULT_IPINFO_ENABLED) && hasApiKey

const clean = (value: unknown): string =>
  value === null || value === undefined
    ? ""
    : String(value).replace(/\s+/g, " ").trim()

const joinValues = (...values: unknown[]): string =>
  values.map(clean).filter(Boolean).join(", ")

export type IpEnrichmentFact = {
  label: string
  value: string
  signal?: boolean
}

const booleanFact = (
  label: string,
  value: unknown,
  signal = false
): IpEnrichmentFact | null =>
  typeof value === "boolean" && (!signal || value)
    ? { label, value: value ? "Yes" : "No", signal: signal && value }
    : null

export const getIpapiPayload = (payload: any): any =>
  payload?.data ?? payload ?? null

export const getIpinfoPayload = (payload: any): any =>
  payload?.data ?? payload ?? null

export const getIpapiFacts = (payload: any): IpEnrichmentFact[] => {
  const data = getIpapiPayload(payload)
  if (!data || typeof data !== "object" || data.error) return []
  const location = data.location ?? {}
  const company = data.company ?? {}
  const asn = data.asn ?? {}
  const abuse = data.abuse ?? {}
  const vpn = data.vpn ?? {}
  const candidates: Array<IpEnrichmentFact | null> = [
    { label: "IP", value: clean(data.ip) },
    { label: "RIR", value: clean(data.rir) },
    {
      label: "Country",
      value:
        joinValues(location.country, location.country_code) ||
        joinValues(data.country, data.country_code, data.cc)
    },
    { label: "Region", value: clean(location.state ?? location.region) },
    { label: "City", value: clean(location.city) },
    {
      label: "Coordinates",
      value: joinValues(
        location.latitude ?? data.lat,
        location.longitude ?? data.lon
      )
    },
    { label: "Timezone", value: clean(location.timezone) },
    {
      label: "ASN",
      value: joinValues(asn.asn ?? data.asn_num, asn.org ?? data.asn_org)
    },
    { label: "ASN route", value: clean(asn.route) },
    {
      label: "Company",
      value: clean(company.name ?? data.company_name)
    },
    { label: "Company type", value: clean(company.type) },
    { label: "Company domain", value: clean(company.domain) },
    { label: "Abuse contact", value: clean(abuse.email) },
    {
      label: "VPN service",
      value: clean(vpn.service),
      signal: Boolean(vpn.service)
    },
    booleanFact("Bogon", data.is_bogon, true),
    booleanFact("Mobile", data.is_mobile),
    booleanFact("Satellite", data.is_satellite),
    booleanFact("Crawler", data.is_crawler, true),
    booleanFact("Datacenter", data.is_datacenter, true),
    booleanFact("TOR", data.is_tor, true),
    booleanFact("Proxy", data.is_proxy, true),
    booleanFact("VPN", data.is_vpn, true),
    booleanFact("Known abuser", data.is_abuser, true)
  ]
  return candidates.filter((fact): fact is IpEnrichmentFact =>
    Boolean(fact?.value)
  )
}

export const getIpinfoFacts = (payload: any): IpEnrichmentFact[] => {
  const data = getIpinfoPayload(payload)
  if (!data || typeof data !== "object" || data.error) return []
  const geo = data.geo ?? {}
  const asn = data.as ?? {}
  const anonymous = data.anonymous ?? {}
  const candidates: Array<IpEnrichmentFact | null> = [
    { label: "IP", value: clean(data.ip) },
    { label: "Hostname", value: clean(data.hostname) },
    {
      label: "Country",
      value:
        joinValues(geo.country, geo.country_code) ||
        joinValues(data.country, data.country_code)
    },
    {
      label: "Continent",
      value:
        joinValues(geo.continent, geo.continent_code) ||
        joinValues(data.continent, data.continent_code)
    },
    { label: "Region", value: joinValues(geo.region, geo.region_code) },
    { label: "City", value: clean(geo.city) },
    { label: "Postal code", value: clean(geo.postal_code) },
    {
      label: "Coordinates",
      value: joinValues(geo.latitude, geo.longitude)
    },
    { label: "Timezone", value: clean(geo.timezone) },
    {
      label: "ASN",
      value: joinValues(asn.asn ?? data.asn, asn.name ?? data.as_name)
    },
    { label: "ASN domain", value: clean(asn.domain ?? data.as_domain) },
    { label: "ASN type", value: clean(asn.type) },
    {
      label: "Privacy service",
      value: clean(anonymous.name),
      signal: Boolean(anonymous.name)
    },
    booleanFact("Anonymous", data.is_anonymous, true),
    booleanFact("Bogon", data.bogon, true),
    booleanFact("Anycast", data.is_anycast),
    booleanFact("Hosting", data.is_hosting, true),
    booleanFact("Mobile", data.is_mobile),
    booleanFact("Satellite", data.is_satellite),
    booleanFact("Proxy", anonymous.is_proxy, true),
    booleanFact("Relay", anonymous.is_relay, true),
    booleanFact("TOR", anonymous.is_tor, true),
    booleanFact("VPN", anonymous.is_vpn, true)
  ]
  return candidates.filter((fact): fact is IpEnrichmentFact =>
    Boolean(fact?.value)
  )
}

export const formatIpEnrichment = (
  provider: "IP-API" | "IPinfo",
  payload: any
): string => {
  const facts =
    provider === "IP-API" ? getIpapiFacts(payload) : getIpinfoFacts(payload)
  if (facts.length === 0) return ""
  const width = Math.max(...facts.map((fact) => fact.label.length + 1))
  return [
    provider,
    ...facts.map(
      (fact) => `- ${`${fact.label}:`.padEnd(width + 1, " ")}${fact.value}`
    )
  ].join("\n")
}

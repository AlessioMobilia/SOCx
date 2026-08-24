export type LabeledIntelValue = {
  label: string
  value: string
  section?: string
}

const SPECIFIC_IDENTITY_LABEL =
  /^(?:ip(?: address)?|domain|url|uri|host(?:name)?|md5|sha-?1|sha-?256|hash|cve|email|asn|mac(?: address)?)$/i

const normalizeLabel = (label: string): string =>
  label.trim().toLowerCase().replace(/[^a-z0-9]+/g, "")

const normalizeIdentityValue = (value: string): string =>
  value
    .trim()
    .toLowerCase()
    .replace(/^hxxps:/, "https:")
    .replace(/^hxxp:/, "http:")
    .replace(/\[\.\]/g, ".")
    .replace(/\s+/g, " ")

export const dedupeIntelFields = <T extends LabeledIntelValue>(
  fields: T[]
): T[] => {
  const specificIdentityValues = new Set(
    fields
      .filter(({ label }) => SPECIFIC_IDENTITY_LABEL.test(label.trim()))
      .map(({ value }) => normalizeIdentityValue(value))
      .filter(Boolean)
  )
  const seen = new Set<string>()

  return fields.filter(({ label, value, section }) => {
    const normalizedValue = normalizeIdentityValue(value)
    if (
      /^ioc$/i.test(label.trim()) &&
      specificIdentityValues.has(normalizedValue)
    ) {
      return false
    }

    const key = `${normalizeLabel(section ?? "")}\u0000${normalizeLabel(label)}\u0000${normalizedValue}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

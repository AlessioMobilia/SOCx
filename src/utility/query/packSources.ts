// Where query packs come from, and how a pasted repository link is turned into
// something the extension can actually fetch.

import type { PackKind } from "./packSchema"

export const QUERY_PACK_SOURCES_KEY = "queryPackSources"

export type PackSource = {
  id: string
  url: string
  enabled: boolean
  label?: string
  builtIn?: boolean
  /** Personal access token header value, for private repositories. */
  token?: string
  /** Whether a valid upstream change replaces the accepted cache immediately. */
  autoAcceptUpdates?: boolean
  /**
   * Dialect ids to import from this source. Empty or missing means "every
   * technology": a SOC that only runs Defender and Splunk selects those two and
   * never downloads the other twenty packs.
   */
  dialects?: string[]
  /** Content hash of the last accepted version, used to detect changes. */
  pinnedHash?: string
  lastFetched?: number
  lastStatus?: "ok" | "error" | "changed" | "never"
  packCount?: number
  /** Hosts the analyst approved for this source's `open` templates. */
  allowedOpenHosts?: string[]
}

/** Shape persisted by SOCx <= 1.5.6, when each URL was tied to one kind. */
export type LegacyPackSource = PackSource & { kind: PackKind }

const REPO = "https://raw.githubusercontent.com/AlessioMobilia/socx-query-packs"
const BRANCH = "main"

export const COMMUNITY_SOURCE_ID = "socx-community-ioc"
export const LEGACY_COMMUNITY_STANDARD_SOURCE_ID = "socx-community-standard"

/** Preconfigured catalogue. Its index contains both IOC and hunting packs. */
export const DEFAULT_PACK_SOURCES: PackSource[] = [
  {
    id: COMMUNITY_SOURCE_ID,
    url: `${REPO}/${BRANCH}/index.json`,
    enabled: true,
    builtIn: true,
    label: "SOCx community query packs",
    autoAcceptUpdates: true,
    lastStatus: "never"
  }
]

export type PackSourceMigration = {
  sources: PackSource[]
  changed: boolean
  /** Old cache id -> source id that now owns those cached packs. */
  cacheSourceIds: Record<string, string>
}

const mergeSelections = (
  sources: Array<Pick<PackSource, "dialects">>
): string[] | undefined => {
  if (
    sources.some(
      (source) =>
        !Array.isArray(source.dialects) || source.dialects.length === 0
    )
  ) {
    return undefined
  }
  return [...new Set(sources.flatMap((source) => source.dialects ?? []))]
}

const mergeStrings = (
  lists: (string[] | undefined)[]
): string[] | undefined => {
  const values = [...new Set(lists.flatMap((list) => list ?? []))]
  return values.length > 0 ? values : undefined
}

/**
 * Upgrades the old kind-specific rows without dropping any user-provided URL.
 * Legacy custom rows retain their ids and settings, but become kind-agnostic.
 * The two historical community rows are the one safe duplicate to collapse.
 */
export const migratePackSources = (
  stored: Array<PackSource | LegacyPackSource>
): PackSourceMigration => {
  const cacheSourceIds: Record<string, string> = {}
  let changed = false
  const communityRows = stored.filter(
    (source) =>
      source.id === COMMUNITY_SOURCE_ID ||
      source.id === LEGACY_COMMUNITY_STANDARD_SOURCE_ID
  )
  const sources: PackSource[] = []

  for (const storedSource of stored) {
    if (
      storedSource.id === COMMUNITY_SOURCE_ID ||
      storedSource.id === LEGACY_COMMUNITY_STANDARD_SOURCE_ID
    ) {
      continue
    }
    const { kind: _legacyKind, ...source } = storedSource as LegacyPackSource
    if (_legacyKind) {
      changed = true
      // An old pin covered only one kind; the first mixed refresh establishes
      // the replacement pin without presenting an expected migration as drift.
      delete source.pinnedHash
    }
    sources.push(source)
  }

  if (communityRows.length > 0) {
    const canonical =
      communityRows.find((source) => source.id === COMMUNITY_SOURCE_ID) ??
      communityRows[0]
    const newest = [...communityRows].sort(
      (a, b) => (b.lastFetched ?? 0) - (a.lastFetched ?? 0)
    )[0]
    const merged: PackSource = {
      ...canonical,
      id: COMMUNITY_SOURCE_ID,
      builtIn: true,
      label: DEFAULT_PACK_SOURCES[0].label,
      enabled: communityRows.some((source) => source.enabled),
      autoAcceptUpdates: communityRows.every(
        (source) => source.autoAcceptUpdates !== false
      ),
      dialects: mergeSelections(communityRows),
      allowedOpenHosts: mergeStrings(
        communityRows.map((source) => source.allowedOpenHosts)
      ),
      lastFetched: newest.lastFetched,
      lastStatus: newest.lastStatus,
      packCount: communityRows.reduce(
        (total, source) => total + (source.packCount ?? 0),
        0
      )
    }
    delete (merged as Partial<LegacyPackSource>).kind

    if (
      communityRows.length > 1 ||
      communityRows[0].id !== COMMUNITY_SOURCE_ID ||
      "kind" in communityRows[0]
    ) {
      changed = true
      delete merged.pinnedHash
    }
    for (const source of communityRows) {
      if (source.id !== COMMUNITY_SOURCE_ID) {
        cacheSourceIds[source.id] = COMMUNITY_SOURCE_ID
      }
    }
    sources.unshift(merged)
  } else {
    sources.unshift({ ...DEFAULT_PACK_SOURCES[0] })
    changed = stored.length > 0
  }

  return { sources, changed, cacheSourceIds }
}

export const QUERY_PACK_REPOSITORY =
  "https://github.com/AlessioMobilia/socx-query-packs"

/**
 * Whether a pack written in `dialect` is part of what this source imports.
 * An unknown dialect is always kept: the decision is then taken again on the
 * pack file itself, which is the only place that always names its language.
 */
export const isSelectedDialect = (
  source: Pick<PackSource, "dialects">,
  dialect?: string
): boolean => {
  const selection = source.dialects
  if (!Array.isArray(selection) || selection.length === 0) return true
  if (!dialect || dialect === "unknown") return true
  return selection.includes(dialect)
}

/** Existing profiles predate the flag, so automatic adoption is the default. */
export const acceptsPackUpdatesAutomatically = (
  source: Pick<PackSource, "autoAcceptUpdates">
): boolean => source.autoAcceptUpdates !== false

/** Stable fingerprint of the selection, so a change re-pins the source. */
export const dialectSelectionTag = (
  source: Pick<PackSource, "dialects">
): string =>
  Array.isArray(source.dialects) && source.dialects.length > 0
    ? [...source.dialects].sort().join(",")
    : "all"

/**
 * Schemes a pack source may be fetched over. TLS is what a public catalogue
 * should use, but an internal repository is often published by a plain HTTP
 * server on the corporate network, so `http:` is accepted as well and flagged
 * to the analyst instead of being refused.
 */
const PACK_SOURCE_PROTOCOLS = ["https:", "http:"]

export const isAllowedPackSourceUrl = (input: string): boolean => {
  try {
    return PACK_SOURCE_PROTOCOLS.includes(new URL(input).protocol)
  } catch {
    return false
  }
}

/**
 * A source fetched in clear text: the query text can be read and rewritten in
 * transit, so every surface that shows a source says so.
 */
export const isPlainHttpPackSourceUrl = (input: string): boolean => {
  try {
    return new URL(input).protocol === "http:"
  } catch {
    return false
  }
}

// ---------------------------------------------------------------- URL rewrite

export type RewriteResult = {
  url: string
  rewritten: boolean
  reason?: string
}

const GITHUB_BLOB =
  /^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/(?:blob|raw)\/([^/]+)\/(.+)$/i
const GITHUB_REPO = /^https?:\/\/github\.com\/([\w.-]+)\/([\w.-]+)\/?$/i
const GITHUB_GIST = /^https?:\/\/gist\.github\.com\/([^/]+)\/([0-9a-f]+)\/?$/i
// Path based so that a self hosted GitLab is handled exactly like gitlab.com.
const GITLAB_BLOB = /^(https?:\/\/[^/]+\/.+?)\/-\/blob\/(.+)$/i

/**
 * Turns a link copied from a browser address bar into the raw file URL. Pasting
 * a `blob` link is the mistake every user makes on the first attempt, and the
 * page it returns is HTML rather than JSON.
 */
export const toRawPackUrl = (input: string): RewriteResult => {
  const url = input.trim()
  if (!url) {
    return { url, rewritten: false }
  }

  const github = url.match(GITHUB_BLOB)
  if (github) {
    const [, owner, repo, ref, path] = github
    return {
      url: `https://raw.githubusercontent.com/${owner}/${repo}/${ref}/${path}`,
      rewritten: true,
      reason: "GitHub blob link rewritten to its raw form"
    }
  }

  const repository = url.match(GITHUB_REPO)
  if (repository) {
    const [, owner, repo] = repository
    return {
      url: `https://raw.githubusercontent.com/${owner}/${repo.replace(/\.git$/i, "")}/HEAD/README.md`,
      rewritten: true,
      reason: "GitHub repository opened at its default-branch README"
    }
  }

  const gist = url.match(GITHUB_GIST)
  if (gist) {
    const [, user, id] = gist
    return {
      url: `https://gist.githubusercontent.com/${user}/${id}/raw`,
      rewritten: true,
      reason: "Gist link rewritten to its raw form"
    }
  }

  const gitlab = url.match(GITLAB_BLOB)
  if (gitlab) {
    const [, base, rest] = gitlab
    return {
      url: `${base}/-/raw/${rest}`,
      rewritten: true,
      reason: "GitLab blob link rewritten to its raw form"
    }
  }

  return { url, rewritten: false }
}

/**
 * A response that is clearly a web page rather than a pack. Reported as its own
 * case so the UI can suggest the raw URL instead of saying "invalid JSON".
 */
export const looksLikeHtmlResponse = (
  body: string,
  contentType?: string | null
): boolean => {
  if (contentType && /text\/html/i.test(contentType)) return true
  return /^\s*<(!doctype|html)\b/i.test(body)
}

/**
 * Resolve a pack path from the index against the index URL itself. The origin
 * check carries the scheme with it, so an HTTPS catalogue can never be talked
 * into reading its packs over plain HTTP, and the other way round.
 */
export const resolvePackUrl = (indexUrl: string, packPath: string): string => {
  const resolved = new URL(packPath.replace(/^\.\//, ""), indexUrl)
  const index = new URL(indexUrl)
  if (
    !PACK_SOURCE_PROTOCOLS.includes(resolved.protocol) ||
    resolved.origin !== index.origin
  ) {
    throw new Error("pack paths must stay on the source origin")
  }
  return resolved.toString()
}

/**
 * Resolve an entry of an index `includes` list. A relative path stays on the
 * origin of the index that referenced it, exactly like a pack path; an absolute
 * URL is allowed so a catalogue can point at a file hosted elsewhere, over
 * HTTPS or over the plain HTTP of an internal server — and the whole tree is
 * content hashed, so a change anywhere follows the source's update-acceptance
 * preference as one atomic catalogue update.
 */
export const resolveIncludeUrl = (
  indexUrl: string,
  reference: string
): string => {
  const trimmed = reference.trim()
  if (/^https?:\/\//i.test(trimmed)) {
    return toRawPackUrl(trimmed).url
  }
  if (/^[a-z]+:/i.test(trimmed)) {
    throw new Error("included indexes must use HTTP or HTTPS")
  }
  return resolvePackUrl(indexUrl, trimmed)
}

/** Cryptographic digest used to pin every fetched file of a source. */
export const hashPackContent = async (content: string): Promise<string> => {
  const bytes = new TextEncoder().encode(content)
  const digest = await crypto.subtle.digest("SHA-256", bytes)
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("")
}

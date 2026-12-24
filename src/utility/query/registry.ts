// Assembles the query library the palette and the context menu read from:
// bundled dialects, packs cached from remote sources, and the analyst's own
// templates. Precedence is user > remote > built-in, and ids are namespaced per
// source so a remote pack can never silently shadow something local.

import { Storage } from "@plasmohq/storage"

import {
  buildPack,
  USER_QUERY_LIBRARY_KEY,
  type UserQueryTemplate
} from "./builder"
import { buildGroupTree, type GroupNode } from "./groups"
import {
  mergeLabels,
  PACK_INDEX_SCHEMA,
  QUERY_PACK_SCHEMA,
  validatePackIndex,
  validateQueryPack,
  type PackIndex,
  type PackIndexEntry,
  type PackKind,
  type QueryDialect,
  type QueryFacet,
  type QueryPack
} from "./packSchema"
import {
  acceptsPackUpdatesAutomatically,
  DEFAULT_PACK_SOURCES,
  dialectSelectionTag,
  hashPackContent,
  isAllowedPackSourceUrl,
  isPlainHttpPackSourceUrl,
  isSelectedDialect,
  looksLikeHtmlResponse,
  migratePackSources,
  QUERY_PACK_SOURCES_KEY,
  resolveIncludeUrl,
  resolvePackUrl,
  toRawPackUrl,
  type LegacyPackSource,
  type PackSource
} from "./packSources"
import {
  parseReadablePack,
  readableFilenameKind,
  readablePackKind
} from "./readablePacks"
import { bundledDialectMap } from "./render"
import type { UserPackImportResult } from "./userImport"

export const QUERY_PACK_CACHE_KEY = "queryPackCache"

const storage = new Storage({ area: "local" })

// Every writer runs in the background, so an in-process queue is enough to keep
// two read-modify-write cycles from overwriting each other.
let pendingWrite: Promise<unknown> = Promise.resolve()
const exclusively = <T>(task: () => Promise<T>): Promise<T> => {
  const run = pendingWrite.then(task, task)
  pendingWrite = run.catch(() => undefined)
  return run
}

export type CachedSource = {
  sourceId: string
  fetchedAt: number
  hash: string
  packs: QueryPack[]
  dialects?: QueryDialect[]
}

export type PackCache = Record<string, CachedSource>

export type FetchOutcome = {
  sourceId: string
  status: "ok" | "error" | "changed" | "html"
  message?: string
  packs?: QueryPack[]
  hash?: string
}

/**
 * The catalogue index is the authority that attests a pack as verified. Pack
 * files may repeat the flag, but older and third-party packs are allowed to
 * omit it. Only an explicit contradiction is rejected.
 */
export const applyIndexVerification = (
  entry: { id: string; verified?: boolean },
  rawPack: unknown,
  pack: QueryPack
): QueryPack => {
  if (typeof entry.verified !== "boolean") return pack

  const explicitPackValue =
    rawPack &&
    typeof rawPack === "object" &&
    Object.prototype.hasOwnProperty.call(rawPack, "verified")
      ? (rawPack as { verified?: unknown }).verified
      : undefined

  if (
    typeof explicitPackValue === "boolean" &&
    explicitPackValue !== entry.verified
  ) {
    throw new Error(`${entry.id}: verification status does not match the index`)
  }

  return { ...pack, verified: entry.verified }
}

// ------------------------------------------------------------------ settings

export const readPackSources = async (): Promise<PackSource[]> => {
  try {
    const stored = await storage.get<Array<PackSource | LegacyPackSource>>(
      QUERY_PACK_SOURCES_KEY
    )
    if (!Array.isArray(stored) || stored.length === 0) {
      return DEFAULT_PACK_SOURCES.map((source) => ({ ...source }))
    }

    const migration = migratePackSources(stored)
    if (migration.changed) {
      try {
        const cache = (await storage.get<PackCache>(QUERY_PACK_CACHE_KEY)) ?? {}
        let cacheChanged = false
        for (const [oldId, sourceId] of Object.entries(
          migration.cacheSourceIds
        )) {
          const legacy = cache[oldId]
          if (!legacy) continue
          const current = cache[sourceId]
          const packs = new Map<string, QueryPack>()
          for (const pack of [...(current?.packs ?? []), ...legacy.packs]) {
            packs.set(`${pack.kind}::${pack.id}`, pack)
          }
          cache[sourceId] = {
            sourceId,
            fetchedAt: Math.max(current?.fetchedAt ?? 0, legacy.fetchedAt),
            // The migrated source deliberately drops its old pin and
            // establishes a fresh hash on the next successful mixed refresh.
            hash: "legacy-source-migration",
            packs: [...packs.values()]
          }
          delete cache[oldId]
          cacheChanged = true
        }
        // Cache first: once the old source row is removed, every cached pack is
        // already available under the surviving id.
        if (cacheChanged) await storage.set(QUERY_PACK_CACHE_KEY, cache)
        await storage.set(QUERY_PACK_SOURCES_KEY, migration.sources)
      } catch {
        // The in-memory migration is still safe to use for this session. A
        // later read retries persistence instead of hiding configured links.
      }
    }
    return migration.sources
  } catch {
    return DEFAULT_PACK_SOURCES.map((source) => ({ ...source }))
  }
}

/**
 * Changes the source list starting from what is stored now. Downloads take
 * seconds, so a list read before one must never be written back after it: it
 * would undo whatever the analyst changed in the meantime. Content cached for a
 * source that is no longer listed is dropped in the same step.
 */
export const updatePackSources = (
  change: (sources: PackSource[]) => PackSource[]
): Promise<PackSource[]> =>
  exclusively(async () => {
    const sources = change(await readPackSources())
    await storage.set(QUERY_PACK_SOURCES_KEY, sources)

    const cache = await readCache()
    const listed = new Set(sources.map((source) => source.id))
    const orphans = Object.keys(cache).filter((id) => !listed.has(id))
    if (orphans.length > 0) {
      for (const id of orphans) delete cache[id]
      await writeCache(cache)
    }
    return sources
  })

/** Stores what a download found; only an accepted one moves the pin forward. */
export const recordFetchOutcomes = (
  outcomes: FetchOutcome[]
): Promise<PackSource[]> => {
  const bySource = new Map(
    outcomes.map((outcome) => [outcome.sourceId, outcome])
  )
  return updatePackSources((sources) =>
    sources.map((source) => {
      const outcome = bySource.get(source.id)
      if (!outcome) return source
      const accepted = outcome.status === "ok"
      return {
        ...source,
        lastFetched: Date.now(),
        lastStatus:
          accepted || outcome.status === "changed" ? outcome.status : "error",
        pinnedHash: accepted ? outcome.hash : source.pinnedHash,
        packCount: accepted ? outcome.packs?.length : source.packCount
      } as PackSource
    })
  )
}

export const readUserLibrary = async (): Promise<UserQueryTemplate[]> => {
  try {
    const stored = await storage.get<UserQueryTemplate[]>(
      USER_QUERY_LIBRARY_KEY
    )
    return Array.isArray(stored) ? stored : []
  } catch {
    return []
  }
}

export const updateUserLibrary = async (
  apply: (templates: UserQueryTemplate[]) => UserPackImportResult
): Promise<UserPackImportResult> => {
  const current = await storage.get<UserQueryTemplate[]>(USER_QUERY_LIBRARY_KEY)
  if (current != null && !Array.isArray(current)) {
    throw new Error("The personal query library could not be read.")
  }
  const result = apply(current ?? [])
  if (result.imported > 0) {
    await storage.set(USER_QUERY_LIBRARY_KEY, result.templates)
  }
  return result
}

const readCache = async (): Promise<PackCache> => {
  try {
    return (await storage.get<PackCache>(QUERY_PACK_CACHE_KEY)) ?? {}
  } catch {
    return {}
  }
}

const writeCache = async (cache: PackCache): Promise<void> => {
  await storage.set(QUERY_PACK_CACHE_KEY, cache)
}

// ------------------------------------------------------------------- fetching

/** Larger than any real catalogue file, small enough to fit in storage. */
export const MAX_SOURCE_BYTES = 4_000_000

const readBoundedText = async (response: Response): Promise<string> => {
  const tooLarge = () =>
    new Error(`file is larger than ${MAX_SOURCE_BYTES / 1_000_000} MB`)
  if (Number(response.headers.get("content-length")) > MAX_SOURCE_BYTES) {
    throw tooLarge()
  }
  const reader = response.body?.getReader()
  if (!reader) return response.text()

  const decoder = new TextDecoder()
  let received = 0
  let text = ""
  while (true) {
    const { done, value } = await reader.read()
    if (done) return text + decoder.decode()
    received += value.byteLength
    if (received > MAX_SOURCE_BYTES) {
      await reader.cancel()
      throw tooLarge()
    }
    text += decoder.decode(value, { stream: true })
  }
}

const fetchText = async (
  url: string,
  token?: string,
  readable = false
): Promise<{ body: string; contentType: string | null }> => {
  if (!isAllowedPackSourceUrl(url)) {
    throw new Error("Query pack sources must use HTTP or HTTPS")
  }
  const headers: Record<string, string> = {
    Accept: readable
      ? "text/markdown, text/plain, application/json"
      : "application/json"
  }
  if (token) {
    // GitHub wants a bearer token, GitLab its own header; both are sent because
    // the unused one is ignored by the other host.
    headers.Authorization = `Bearer ${token}`
    headers["PRIVATE-TOKEN"] = token
  }
  const response = await fetch(url, {
    headers,
    credentials: "omit",
    redirect: token ? "error" : "follow",
    signal: AbortSignal.timeout(15_000)
  })
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`)
  }
  if (url.startsWith("https:") && response.url?.startsWith("http:")) {
    throw new Error("the source redirects from HTTPS to plain HTTP")
  }
  return {
    body: await readBoundedText(response),
    contentType: response.headers.get("content-type")
  }
}

/** Guard rails for a catalogue that links to other catalogues. */
export const MAX_INDEX_DEPTH = 4
export const MAX_INDEX_FILES = 60

type IndexWalk = {
  source: PackSource
  /** Everything fetched, in fetch order: this is what the pin hashes. */
  contentParts: string[]
  visited: Set<string>
  /** Named by an index, which may attach labels: links must not take them. */
  listed: Set<string>
  packs: QueryPack[]
  packIds: Set<string>
  warnings: string[]
  files: number
}

const parseSourceJson = (body: string, readable: boolean) => {
  if (!readable) return JSON.parse(body)
  if (!body.trimStart().startsWith("{")) return null
  try {
    const parsed = JSON.parse(body)
    return parsed?.schema === PACK_INDEX_SCHEMA ||
      parsed?.schema === QUERY_PACK_SCHEMA
      ? parsed
      : null
  } catch {
    return null
  }
}

const sameGitHubRepository = (left: URL, right: URL) =>
  left.hostname !== "raw.githubusercontent.com" ||
  left.pathname.split("/").slice(1, 3).join("/").toLowerCase() ===
    right.pathname.split("/").slice(1, 3).join("/").toLowerCase()

/**
 * Facets declared by an index apply to every pack it lists, so a SOC can name
 * its dimensions once — `customer`, `tenant`, `squad` — instead of repeating
 * them in every file. A pack's own declaration wins on the label.
 */
export const mergeFacets = (
  ...lists: (QueryFacet[] | undefined)[]
): QueryFacet[] | undefined => {
  const merged: QueryFacet[] = []
  const seen = new Set<string>()
  for (const list of lists) {
    for (const facet of list ?? []) {
      if (seen.has(facet.id)) continue
      seen.add(facet.id)
      merged.push(facet)
    }
  }
  return merged.length > 0 ? merged : undefined
}

/**
 * Applies what the catalogue knows about a file to the pack it holds: the
 * verification flag, the facet dimensions, and the labels the index attached to
 * that entry — which is how one file per customer gets tagged without touching
 * the pack itself.
 */
export const applyIndexMetadata = (
  entry: PackIndexEntry,
  rawPack: unknown,
  pack: QueryPack,
  indexFacets: (QueryFacet[] | undefined)[]
): QueryPack => {
  const verified = applyIndexVerification(entry, rawPack, pack)
  return {
    ...verified,
    facets: mergeFacets(verified.facets, ...indexFacets),
    labels: mergeLabels(entry.labels, verified.labels)
  }
}

/**
 * A plain HTTP source that cannot be reached at all is worth a hint: the server
 * may be down, but the request can also have been stopped by the browser or by
 * a policy that only allows TLS, and "Failed to fetch" alone sends the analyst
 * looking in the wrong place.
 */
export const describeFetchFailure = (error: unknown, url: string): string => {
  const message = error instanceof Error ? error.message : "fetch failed"
  if (!isPlainHttpPackSourceUrl(url) || !/fetch|network/i.test(message)) {
    return message
  }
  return `${message} — this source is plain HTTP; check that the server is reachable and that the browser is allowed to load it without TLS.`
}

/**
 * Downloads one source. A source URL may point at a single pack file, at an
 * index, or at an index that only links to other index files; all three are
 * accepted so a team can host one file, or split a large catalogue across as
 * many files as it likes.
 */
export const fetchSource = async (
  source: PackSource,
  options: { acceptChange?: boolean } = {}
): Promise<FetchOutcome> => {
  const { url } = toRawPackUrl(source.url)
  const knownDialects = new Set(bundledDialectMap().keys())
  const fetchCatalogueFile = (target: string) => {
    const sourceUrl = new URL(url)
    const targetUrl = new URL(target)
    return fetchText(
      target,
      source.token &&
        targetUrl.origin === sourceUrl.origin &&
        sameGitHubRepository(sourceUrl, targetUrl)
        ? source.token
        : undefined,
      Boolean(readablePackKind(target, knownDialects))
    )
  }

  const isReadable = (path: string) =>
    Boolean(readableFilenameKind(path, knownDialects))

  const fallbackDialect =
    source.dialects?.length === 1 ? source.dialects[0] : undefined
  const walkReadable = async (
    fileUrl: string,
    body: string,
    depth: number,
    walk: IndexWalk,
    facets: (QueryFacet[] | undefined)[],
    entry?: PackIndexEntry
  ): Promise<void> => {
    const path = new URL(fileUrl).pathname.split("/").pop() ?? ""
    const { packs, links, warnings } = parseReadablePack(body, {
      filename: path,
      referenceUrl: fileUrl,
      id: (await hashPackContent(fileUrl)).slice(0, 16),
      knownDialects,
      fallbackDialect
    })
    walk.warnings.push(...warnings.map((warning) => `${path}: ${warning}`))
    if (entry) {
      if (packs.length === 0) {
        throw new Error(
          `${entry.path}: ${warnings[0] ?? "no supported query found"}`
        )
      }
      const count = packs.reduce(
        (total, pack) => total + pack.templates.length,
        0
      )
      if (entry.templates !== undefined && entry.templates !== count) {
        walk.warnings.push(
          `${path}: the index expects ${entry.templates} queries, the file has ${count} usable`
        )
      }
    }
    for (const pack of packs) {
      if (!isSelectedDialect(source, pack.dialect)) continue
      walk.packs.push(
        entry
          ? applyIndexMetadata(entry, undefined, pack, facets)
          : { ...pack, facets: mergeFacets(...facets) }
      )
    }

    for (const link of links) {
      if (/^(?:[a-z][a-z0-9+.-]*:|[\\/#])/i.test(link)) continue
      const currentUrl = new URL(fileUrl)
      if (!URL.canParse(link, currentUrl)) continue
      const target = new URL(link, currentUrl)
      if (
        target.origin !== currentUrl.origin ||
        !sameGitHubRepository(currentUrl, target)
      )
        continue
      if (
        target.hostname === "raw.githubusercontent.com" &&
        target.pathname.split("/")[3] !== currentUrl.pathname.split("/")[3]
      )
        continue
      target.hash = ""
      if (!readablePackKind(target.href, knownDialects)) continue
      if (walk.visited.has(target.href) || walk.listed.has(target.href)) {
        continue
      }
      if (depth >= MAX_INDEX_DEPTH || walk.files >= MAX_INDEX_FILES) {
        walk.warnings.push(`${path}: linked query file limit reached`)
        break
      }
      walk.visited.add(target.href)
      walk.files += 1
      const linked = await fetchCatalogueFile(target.href).catch(
        (error: unknown) => {
          if (error instanceof Error && error.message === "HTTP 404")
            return null
          throw error
        }
      )
      if (!linked || looksLikeHtmlResponse(linked.body, linked.contentType)) {
        walk.warnings.push(
          `Skipped ${target.pathname.split("/").pop()}: query file unavailable`
        )
        continue
      }
      walk.contentParts.push(`readable:${target.href}\n${linked.body}`)
      await walkReadable(target.href, linked.body, depth + 1, walk, facets)
    }
  }

  const walkIndex = async (
    indexUrl: string,
    index: PackIndex,
    inheritedFacets: (QueryFacet[] | undefined)[],
    depth: number,
    walk: IndexWalk
  ): Promise<void> => {
    const facetChain = [index.facets, ...inheritedFacets]
    for (const { path } of index.packs) {
      walk.listed.add(resolvePackUrl(indexUrl, path))
    }

    for (const entry of index.packs) {
      // The index names the language of every JSON file, so an unselected
      // technology is never downloaded. A readable file names its own.
      const readable = isReadable(entry.path)
      if (!readable && !isSelectedDialect(walk.source, entry.dialect)) continue
      if (walk.files >= MAX_INDEX_FILES) {
        throw new Error(
          `catalogue is larger than ${MAX_INDEX_FILES} files; split it into separate sources`
        )
      }
      const packUrl = resolvePackUrl(indexUrl, entry.path)
      if (walk.visited.has(packUrl)) continue
      walk.visited.add(packUrl)
      walk.files += 1

      const packBody = await fetchCatalogueFile(packUrl)
      if (looksLikeHtmlResponse(packBody.body, packBody.contentType)) {
        throw new Error(`${entry.id} returned HTML instead of JSON`)
      }
      const rawPack = parseSourceJson(packBody.body, readable)
      if (!rawPack) {
        walk.contentParts.push(`readable:${packUrl}\n${packBody.body}`)
        await walkReadable(
          packUrl,
          packBody.body,
          depth,
          walk,
          facetChain,
          entry
        )
        continue
      }
      const pack = validateQueryPack(rawPack, { knownDialects })
      if (!pack.ok) {
        throw new Error(
          `${entry.id}: ${pack.errors[0]?.message ?? "invalid pack"}`
        )
      }
      if (pack.value.id !== entry.id || pack.value.kind !== entry.kind) {
        throw new Error(`${entry.id}: index metadata does not match the pack`)
      }
      if (
        typeof entry.templates === "number" &&
        entry.templates !== pack.value.templates.length
      ) {
        throw new Error(`${entry.id}: template count does not match the index`)
      }
      // Checked again on the file itself: an index may omit the dialect, a pack
      // never does.
      if (!isSelectedDialect(walk.source, pack.value.dialect)) continue
      // Ids are namespaced per source, not per file, so two files of the same
      // catalogue claiming one id would make their templates indistinguishable.
      if (walk.packIds.has(pack.value.id)) {
        throw new Error(
          `${entry.id}: this catalogue declares the pack id twice`
        )
      }
      walk.packIds.add(pack.value.id)
      walk.contentParts.push(`pack:${packUrl}\n${packBody.body}`)
      walk.packs.push(
        applyIndexMetadata(entry, rawPack, pack.value, facetChain)
      )
    }

    if ((index.includes ?? []).length === 0) return
    if (depth >= MAX_INDEX_DEPTH) {
      throw new Error(
        `included indexes are nested deeper than ${MAX_INDEX_DEPTH} levels`
      )
    }

    for (const reference of index.includes ?? []) {
      if (walk.files >= MAX_INDEX_FILES) {
        throw new Error(
          `catalogue is larger than ${MAX_INDEX_FILES} files; split it into separate sources`
        )
      }
      const includedUrl = resolveIncludeUrl(indexUrl, reference)
      // A diamond in the include graph is a mistake, not a failure.
      if (walk.visited.has(includedUrl)) continue
      walk.visited.add(includedUrl)
      walk.files += 1

      const included = await fetchCatalogueFile(includedUrl)
      if (looksLikeHtmlResponse(included.body, included.contentType)) {
        throw new Error(`${reference} returned HTML instead of JSON`)
      }
      walk.contentParts.push(`index:${includedUrl}\n${included.body}`)
      const readable = Boolean(readablePackKind(includedUrl, knownDialects))
      const parsedInclude = parseSourceJson(included.body, readable)
      if (readable && !parsedInclude) {
        const before = walk.packs.length
        await walkReadable(
          includedUrl,
          included.body,
          depth + 1,
          walk,
          facetChain
        )
        if (walk.packs.length === before) {
          walk.warnings.push(`${reference}: no query was imported`)
        }
        continue
      }

      // An include may name another index or, for convenience, a pack file.
      if (parsedInclude?.schema === PACK_INDEX_SCHEMA) {
        const nested = validatePackIndex(parsedInclude, { isReadable })
        if (!nested.ok) {
          throw new Error(
            `${reference}: ${nested.errors[0]?.message ?? "invalid index"}`
          )
        }
        walk.warnings.push(...nested.warnings.map(({ message }) => message))
        await walkIndex(includedUrl, nested.value, facetChain, depth + 1, walk)
        continue
      }

      const pack = validateQueryPack(parsedInclude, { knownDialects })
      if (!pack.ok) {
        throw new Error(
          `${reference}: ${pack.errors[0]?.message ?? "invalid pack or index"}`
        )
      }
      if (!isSelectedDialect(walk.source, pack.value.dialect)) continue
      if (walk.packIds.has(pack.value.id)) {
        throw new Error(
          `${reference}: this catalogue declares the pack id twice`
        )
      }
      walk.packIds.add(pack.value.id)
      walk.packs.push({
        ...pack.value,
        facets: mergeFacets(pack.value.facets, ...facetChain)
      })
    }
  }

  try {
    const { body, contentType } = await fetchCatalogueFile(url)

    if (looksLikeHtmlResponse(body, contentType)) {
      return {
        sourceId: source.id,
        status: "html",
        message:
          "The URL returned a web page rather than a pack file. Use the raw link."
      }
    }

    const packs: QueryPack[] = []
    const contentParts = [`source:${url}\n${body}`]
    const walk: IndexWalk = {
      source,
      contentParts,
      visited: new Set([url]),
      listed: new Set<string>(),
      packs,
      packIds: new Set<string>(),
      warnings: [],
      files: 1
    }
    const readable = Boolean(readablePackKind(url, knownDialects))
    const parsed = parseSourceJson(body, readable)

    if (readable && !parsed) {
      await walkReadable(url, body, 0, walk, [])
    } else if (parsed?.schema === PACK_INDEX_SCHEMA) {
      const index = validatePackIndex(parsed, { isReadable })
      if (!index.ok) {
        return {
          sourceId: source.id,
          status: "error",
          message: index.errors[0]?.message ?? "invalid index"
        }
      }

      walk.warnings.push(...index.warnings.map(({ message }) => message))
      try {
        await walkIndex(url, index.value, [], 0, walk)
      } catch (error) {
        // Keep serving the previously accepted cache instead of adopting a
        // catalogue that is silently missing one of its declared packs.
        return {
          sourceId: source.id,
          status: "error",
          message:
            error instanceof Error ? error.message : "Unable to load the index"
        }
      }
    } else {
      const pack = validateQueryPack(parsed, { knownDialects })
      if (!pack.ok) {
        return {
          sourceId: source.id,
          status: "error",
          message: pack.errors[0]?.message ?? "invalid pack"
        }
      }
      if (!isSelectedDialect(source, pack.value.dialect)) {
        return {
          sourceId: source.id,
          status: "error",
          message: `This file holds ${pack.value.dialect} queries, which this source is set not to import.`
        }
      }
      packs.push(pack.value)
    }

    if (packs.length === 0) {
      return {
        sourceId: source.id,
        status: "error",
        message:
          walk.warnings[0] ??
          (readable
            ? "No supported query found. Label Markdown blocks with a language or select one technology for unlabelled blocks and plain text."
            : "The source contains no query pack.")
      }
    }

    // The selection is part of what was imported, so narrowing or widening it
    // re-pins the source instead of silently reusing the old fingerprint.
    contentParts.push(`dialects:${dialectSelectionTag(source)}`)
    const hash = await hashPackContent(contentParts.join("\n\n"))
    if (
      source.pinnedHash &&
      source.pinnedHash !== hash &&
      !options.acceptChange
    ) {
      return {
        sourceId: source.id,
        status: "changed",
        hash,
        message: "The source changed since it was last accepted."
      }
    }

    await exclusively(async () => {
      const cache = await readCache()
      cache[source.id] = {
        sourceId: source.id,
        fetchedAt: Date.now(),
        hash,
        packs
      }
      await writeCache(cache)
    })

    const shownWarnings = walk.warnings.slice(0, 3)
    const extra = walk.warnings.length - shownWarnings.length
    if (extra > 0) shownWarnings.push(`${extra} more import warnings`)
    return {
      sourceId: source.id,
      status: "ok",
      packs,
      hash,
      message: shownWarnings.length ? shownWarnings.join(" · ") : undefined
    }
  } catch (error) {
    return {
      sourceId: source.id,
      status: "error",
      message: describeFetchFailure(error, url)
    }
  }
}

export const refreshAllSources = async (
  options: { acceptChange?: boolean } = {}
): Promise<FetchOutcome[]> => {
  const sources = await readPackSources()
  const outcomes: FetchOutcome[] = []
  for (const source of sources) {
    if (!source.enabled) continue
    outcomes.push(
      await fetchSource(source, {
        acceptChange:
          options.acceptChange === true ||
          acceptsPackUpdatesAutomatically(source)
      })
    )
  }
  await recordFetchOutcomes(outcomes)
  return outcomes
}

// ------------------------------------------------------------------ assembling

export type QueryLibrary = {
  packs: QueryPack[]
  dialects: Map<string, QueryDialect>
  tree: GroupNode[]
}

/**
 * Personal templates are wrapped in a synthetic pack so that everything
 * downstream — grouping, rendering, the palette — sees one uniform shape.
 */
export const userLibraryToPacks = (
  templates: UserQueryTemplate[]
): QueryPack[] => {
  const packs: QueryPack[] = []
  const knownDialects = new Set(bundledDialectMap().keys())

  for (const template of templates) {
    const kind = template.kind
    const built = buildPack(
      [template],
      kind,
      {
        id: `my-query-${template.id}`,
        name: kind === "ioc" ? "My IOC queries" : "My hunting queries",
        description: "Templates saved in this browser."
      },
      { knownDialects }
    )
    if (built.ok) {
      packs.push({
        ...built.pack,
        sourceId: "user",
        sourceLabel: "My queries",
        sourceBuiltIn: false
      })
    }
  }

  return packs
}

export const loadLibrary = async (
  filter: { kind?: PackKind } = {}
): Promise<QueryLibrary> => {
  const [cache, userTemplates, sources] = await Promise.all([
    readCache(),
    readUserLibrary(),
    readPackSources()
  ])

  const bySourceId = new Map(sources.map((source) => [source.id, source]))
  const remotePacks: QueryPack[] = []
  for (const cached of Object.values(cache)) {
    const source = bySourceId.get(cached.sourceId)
    if (!source || !source.enabled) continue
    remotePacks.push(
      ...cached.packs
        // Narrowing the technology selection takes effect at once, without
        // waiting for the next refresh to prune the cache.
        .filter((pack) => isSelectedDialect(source, pack.dialect))
        .map((pack) => ({
          ...pack,
          sourceId: cached.sourceId,
          sourceLabel: source.label?.trim() || source.url,
          sourceBuiltIn: source.builtIn === true
        }))
    )
  }

  // Packs retain their source namespace; equal ids from two team catalogues do
  // not shadow each other, and personal templates stay alongside community
  // templates with the same id.
  const all = [...remotePacks, ...userLibraryToPacks(userTemplates)]
  const packs = all.filter((pack) => !filter.kind || pack.kind === filter.kind)

  return {
    packs,
    dialects: bundledDialectMap(),
    tree: buildGroupTree(packs)
  }
}

// -------------------------------------------------------- platform matching

export type PlatformMatch = {
  pack: QueryPack
  score: number
}

const hostMatches = (hostname: string, candidate: string): boolean =>
  hostname === candidate || hostname.endsWith(`.${candidate}`)

/**
 * Path hints are always matched case insensitively. A leading `(?i)` written by
 * an author used to PCRE is stripped rather than allowed to throw: JavaScript
 * has no inline flags, so the pattern would silently never match.
 */
const NESTED_QUANTIFIER = /\([^)]*[*+][^)]*\)\s*(?:[*+]|\{\d)/

export const buildSafeMatchPattern = (pattern: string, flags = ""): RegExp => {
  if (pattern.length > 500 || NESTED_QUANTIFIER.test(pattern)) {
    throw new Error("unsafe or oversized URL match pattern")
  }
  return new RegExp(pattern, flags)
}

export const buildPathHint = (pattern: string): RegExp =>
  buildSafeMatchPattern(pattern.replace(/^\(\?i\)/, ""), "i")

/**
 * Which packs belong to the page currently open. Hostname alone is not enough:
 * Sentinel lives inside the Azure portal next to everything else, hence the
 * optional path hint.
 */
export const matchPacksForUrl = (
  packs: QueryPack[],
  pageUrl: string
): PlatformMatch[] => {
  let url: URL
  try {
    url = new URL(pageUrl.slice(0, 8192))
  } catch {
    return []
  }

  const matches: PlatformMatch[] = []
  for (const pack of packs) {
    const hostnames = pack.match?.hostnames ?? []
    const patterns = pack.match?.urlPatterns ?? []

    let score = 0
    if (hostnames.some((candidate) => hostMatches(url.hostname, candidate))) {
      score += 2
    }
    if (
      patterns.some((pattern) => {
        try {
          return buildSafeMatchPattern(pattern).test(pageUrl.slice(0, 8192))
        } catch {
          return false
        }
      })
    ) {
      score += 2
    }
    if (score > 0 && pack.match?.pathHint) {
      try {
        // The hash is part of the route on single page consoles: the Azure
        // portal puts the whole Sentinel path after the # sign.
        const route = `${url.pathname}${url.search}${url.hash}`.slice(0, 8192)
        if (!buildPathHint(pack.match.pathHint).test(route)) {
          continue
        }
        score += 1
      } catch {
        // A malformed hint is ignored rather than fatal.
      }
    }

    if (score > 0) {
      matches.push({ pack, score })
    }
  }

  return matches.sort((a, b) => b.score - a.score)
}

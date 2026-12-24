// Source management for query packs: list, add, refresh, accept a changed
// source, remove. The fetch has to happen in the background because that is the
// context host permissions apply to.

import type { PlasmoMessaging } from "@plasmohq/messaging"

import {
  acceptsPackUpdatesAutomatically,
  isAllowedPackSourceUrl,
  toRawPackUrl,
  type PackSource
} from "../../utility/query/packSources"
import {
  fetchSource,
  readPackSources,
  recordFetchOutcomes,
  updatePackSources,
  type FetchOutcome
} from "../../utility/query/registry"

export type QuerySourcesRequest =
  | { action: "list" }
  | { action: "add"; source: Omit<PackSource, "id"> & { id?: string } }
  | { action: "update"; id: string; patch: Partial<PackSource> }
  | { action: "remove"; id: string }
  | { action: "refresh"; id?: string; acceptChange?: boolean }

export type QuerySourcesResponse = {
  sources: PackSource[]
  outcomes?: {
    sourceId: string
    status: string
    message?: string
    packCount?: number
    hash?: string
  }[]
  error?: string
}

const newId = (label: string): string =>
  `${
    label
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 40) || "source"
  }-${Date.now().toString(36)}`

const describe = (outcome: FetchOutcome) => ({
  sourceId: outcome.sourceId,
  status: outcome.status,
  message: outcome.message,
  packCount: outcome.packs?.length,
  hash: outcome.hash
})

const handler: PlasmoMessaging.MessageHandler<
  QuerySourcesRequest,
  QuerySourcesResponse
> = async (req, res) => {
  const body = req.body

  if (!body || body.action === "list") {
    res.send({ sources: await readPackSources() })
    return
  }

  if (body.action === "add") {
    const rewritten = toRawPackUrl(body.source.url)
    if (!isAllowedPackSourceUrl(rewritten.url)) {
      res.send({
        sources: await readPackSources(),
        error: "Query pack sources must use a valid HTTP or HTTPS URL."
      })
      return
    }
    const source: PackSource = {
      ...body.source,
      id: body.source.id ?? newId(body.source.label ?? "source"),
      url: rewritten.url,
      enabled: body.source.enabled !== false,
      autoAcceptUpdates: body.source.autoAcceptUpdates !== false,
      lastStatus: "never"
    }
    await updatePackSources((sources) => [...sources, source])

    const outcome = await fetchSource(source, {
      acceptChange: acceptsPackUpdatesAutomatically(source)
    })
    const message =
      outcome.message ?? (rewritten.rewritten ? rewritten.reason : undefined)
    res.send({
      sources: await recordFetchOutcomes([outcome]),
      outcomes: [{ ...describe(outcome), message }]
    })
    return
  }

  if (body.action === "update") {
    const sources = await updatePackSources((current) =>
      current.map((source) =>
        source.id === body.id ? { ...source, ...body.patch } : source
      )
    )

    // Narrowing or widening the technology selection changes what the source
    // actually holds, so it is re-imported straight away — and the new content
    // is accepted, because the analyst is the one who asked for the change.
    const target = sources.find((source) => source.id === body.id)
    if (
      target &&
      ("dialects" in body.patch ||
        (body.patch.autoAcceptUpdates === true &&
          target.lastStatus === "changed"))
    ) {
      const outcome = await fetchSource(target, { acceptChange: true })
      res.send({
        sources: await recordFetchOutcomes([outcome]),
        outcomes: [describe(outcome)]
      })
      return
    }

    res.send({ sources })
    return
  }

  if (body.action === "remove") {
    // Built-in rows are disabled rather than deleted, so the default catalogue
    // can always be switched back on.
    const sources = await updatePackSources((current) =>
      current
        .filter((source) => source.id !== body.id || source.builtIn)
        .map((source) =>
          source.id === body.id ? { ...source, enabled: false } : source
        )
    )
    res.send({ sources })
    return
  }

  if (body.action === "refresh") {
    const current = await readPackSources()
    const targets = body.id
      ? current.filter((source) => source.id === body.id)
      : current.filter((source) => source.enabled)

    const outcomes: FetchOutcome[] = []
    for (const source of targets) {
      outcomes.push(
        await fetchSource(source, {
          acceptChange:
            body.acceptChange === true ||
            acceptsPackUpdatesAutomatically(source)
        })
      )
    }
    res.send({
      sources: await recordFetchOutcomes(outcomes),
      outcomes: outcomes.map(describe)
    })
    return
  }

  res.send({ sources: await readPackSources(), error: "unknown action" })
}

export default handler

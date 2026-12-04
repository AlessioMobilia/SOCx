import {
  ArrowPathIcon,
  ArrowTopRightOnSquareIcon,
  ArrowUpTrayIcon,
  CheckCircleIcon,
  MagnifyingGlassIcon,
  PlusCircleIcon,
  TrashIcon
} from "@heroicons/react/24/outline"
import React, { useCallback, useEffect, useMemo, useState } from "react"

import { sendToBackground } from "@plasmohq/messaging"

import {
  isPlainHttpPackSourceUrl,
  QUERY_PACK_REPOSITORY,
  toRawPackUrl,
  type PackSource
} from "../utility/query/packSources"
import {
  MAX_QUERY_CHARS,
  MAX_READABLE_PACK_CHARS
} from "../utility/query/readablePacks"
import { bundledDialectMap } from "../utility/query/render"
import type {
  PersonalQueryRequest,
  PersonalQueryResponse
} from "../utility/query/userImport"

const cardClass =
  "rounded-socx-lg border border-socx-border-light bg-white/90 p-6 shadow-sm dark:border-socx-border-dark dark:bg-socx-night-soft/80"
const labelClass =
  "text-xs font-semibold uppercase tracking-[0.3em] text-socx-muted dark:text-socx-muted-dark"
const inputClass =
  "w-full rounded-lg border border-socx-border-light bg-white/85 px-3 py-2 text-sm text-socx-ink outline-none transition focus:border-socx-accent focus:ring-2 focus:ring-socx-accent/40 dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white"
const buttonClass =
  "inline-flex items-center justify-center gap-2 rounded-full border border-socx-border-light px-3 py-1.5 text-xs font-semibold text-socx-ink transition hover:border-socx-accent hover:text-socx-accent disabled:cursor-not-allowed disabled:opacity-40 dark:border-socx-border-dark dark:text-white"

type Outcome = {
  sourceId: string
  status: string
  message?: string
  packCount?: number
}

export interface QueryPackSettingsProps {
  paletteEnabled: boolean
  menuEnabled: boolean
  paletteScope: "matched" | "all"
  onPaletteToggle: (value: boolean) => void
  onMenuToggle: (value: boolean) => void
  onPaletteScopeChange: (value: "matched" | "all") => void
}

const STATUS_TONE: Record<string, string> = {
  ok: "text-emerald-600 dark:text-emerald-400",
  changed: "text-amber-600 dark:text-amber-400",
  error: "text-rose-600 dark:text-rose-400",
  html: "text-rose-600 dark:text-rose-400",
  never: "text-socx-muted dark:text-socx-muted-dark"
}

type Technology = { id: string; label: string; vendors: string[] }

/**
 * Which technologies a source imports. Nothing selected means everything, which
 * is both the default and what a team with a single catalogue wants; picking a
 * few keeps a Defender-only SOC from downloading twenty other pack files.
 */
const TechnologyPicker: React.FC<{
  technologies: Technology[]
  selected: string[]
  disabled?: boolean
  onChange: (dialects: string[]) => void
}> = ({ technologies, selected, disabled, onChange }) => {
  const chosen = new Set(selected)
  const summary =
    chosen.size === 0
      ? "All technologies"
      : `${chosen.size} selected · ${[...chosen]
          .map((id) => id.toUpperCase())
          .slice(0, 4)
          .join(", ")}${chosen.size > 4 ? "…" : ""}`

  return (
    <details className="rounded-lg border border-socx-border-light px-3 py-2 dark:border-socx-border-dark">
      <summary className="cursor-pointer text-[11px] font-semibold text-socx-muted dark:text-socx-muted-dark">
        Technologies: {summary}
      </summary>
      <div className="mt-2 space-y-2">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className={buttonClass}
            disabled={disabled || chosen.size === 0}
            onClick={() => onChange([])}>
            Import every technology
          </button>
        </div>
        <div className="grid gap-1 sm:grid-cols-2 lg:grid-cols-3">
          {technologies.map((technology) => {
            const active = chosen.has(technology.id)
            return (
              <label
                key={technology.id}
                title={technology.vendors.join(", ")}
                className={`flex cursor-pointer items-start gap-2 rounded-lg border px-2 py-1.5 text-[11px] transition ${
                  active
                    ? "border-socx-accent bg-socx-accent/10"
                    : "border-socx-border-light hover:border-socx-accent dark:border-socx-border-dark"
                }`}>
                <input
                  type="checkbox"
                  className="mt-0.5 accent-socx-accent"
                  checked={active}
                  disabled={disabled}
                  onChange={() =>
                    onChange(
                      active
                        ? selected.filter((id) => id !== technology.id)
                        : [...selected, technology.id]
                    )
                  }
                />
                <span className="min-w-0">
                  <span className="block font-semibold uppercase">
                    {technology.id}
                  </span>
                  <span className="block truncate text-socx-muted dark:text-socx-muted-dark">
                    {technology.label}
                  </span>
                </span>
              </label>
            )
          })}
        </div>
        <p className="text-[11px] text-socx-muted dark:text-socx-muted-dark">
          Packs written in an unselected language are never downloaded. Changing
          the selection refreshes this source.
        </p>
      </div>
    </details>
  )
}

const PersonalQueries = ({ technologies }: { technologies: Technology[] }) => {
  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [dialect, setDialect] = useState("")
  const [query, setQuery] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const [notice, setNotice] = useState("")
  const [warnings, setWarnings] = useState<string[]>([])

  const save = async (
    request: () => PersonalQueryRequest | Promise<PersonalQueryRequest>
  ): Promise<boolean> => {
    setBusy(true)
    setError("")
    setNotice("")
    setWarnings([])
    try {
      const body = await request()
      const result = await sendToBackground<
        PersonalQueryRequest,
        PersonalQueryResponse
      >({
        name: "query-personal",
        body
      })
      if (!result?.imported) {
        setError(
          result?.errors.join(" · ") || "Unable to save personal queries."
        )
        return false
      }
      setNotice(
        `${result.imported} ${result.imported === 1 ? "query" : "queries"} added to My queries.`
      )
      setWarnings(result.warnings)
      return true
    } catch (issue) {
      setError(
        issue instanceof Error
          ? issue.message
          : "Unable to save personal queries."
      )
      return false
    } finally {
      setBusy(false)
    }
  }

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault()
    const saved = await save(() => ({
      action: "add",
      query: { name, description, dialect, body: query }
    }))
    if (saved) {
      setName("")
      setDescription("")
      setQuery("")
    }
  }

  const importFile = (file: File) =>
    save(async () => {
      if (!/\.json$/i.test(file.name) && file.size > MAX_READABLE_PACK_CHARS) {
        throw new Error("The selected query file is too large.")
      }
      return {
        action: "import",
        filename: file.name,
        text: await file.text(),
        dialect
      }
    })

  return (
    <section
      id="personal-queries"
      className="scroll-mt-6 space-y-3 rounded-xl border border-socx-border-light p-4 dark:border-socx-border-dark">
      <h2 className="text-sm font-semibold">Add to My queries</h2>
      <form
        className="space-y-3"
        onSubmit={(event) => void handleSubmit(event)}>
        <fieldset disabled={busy} className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <label className="space-y-1 text-xs font-semibold">
              Query name
              <input
                className={inputClass}
                required
                maxLength={160}
                value={name}
                onChange={(event) => setName(event.target.value)}
              />
            </label>
            <label className="space-y-1 text-xs font-semibold">
              Query language
              <select
                className={inputClass}
                required
                value={dialect}
                onChange={(event) => setDialect(event.target.value)}>
                <option value="">Choose a language</option>
                {technologies.map((technology) => (
                  <option key={technology.id} value={technology.id}>
                    {technology.label}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="block space-y-1 text-xs font-semibold">
            Description (optional)
            <textarea
              className={inputClass}
              rows={2}
              maxLength={2000}
              value={description}
              onChange={(event) => setDescription(event.target.value)}
            />
          </label>
          <label className="block space-y-1 text-xs font-semibold">
            Query text
            <textarea
              className={`${inputClass} font-mono`}
              rows={4}
              required
              spellCheck={false}
              maxLength={MAX_QUERY_CHARS}
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <div className="flex flex-wrap gap-2">
            <button
              type="submit"
              className={buttonClass}
              disabled={!name.trim() || !dialect || !query.trim()}>
              <PlusCircleIcon className="h-3.5 w-3.5" />
              Add query
            </button>
            <label
              className={`${buttonClass} cursor-pointer focus-within:ring-2 focus-within:ring-socx-accent`}>
              <ArrowUpTrayIcon className="h-3.5 w-3.5" />
              Import from file
              <input
                className="sr-only"
                type="file"
                accept={[
                  ".txt",
                  ".md",
                  ".markdown",
                  ".json",
                  ".ps1",
                  ".kusto",
                  "text/plain",
                  ...technologies.map(({ id }) => `.${id}`)
                ].join(",")}
                onChange={(event) => {
                  const file = event.target.files?.[0]
                  if (file) void importFile(file)
                  event.target.value = ""
                }}
              />
            </label>
          </div>
        </fieldset>
      </form>
      <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
        Import a query file, a Markdown collection or a SOCx JSON pack. Choose a
        language for .txt files and unlabelled Markdown blocks.
      </p>
      {error && (
        <p role="alert" className="text-xs text-socx-danger">
          {error}
        </p>
      )}
      {notice && (
        <p role="status" className="text-xs text-emerald-600">
          {notice}
        </p>
      )}
      {warnings.length > 0 && (
        <p className="text-xs text-amber-700 dark:text-amber-300">
          {warnings.slice(0, 3).join(" · ")}
          {warnings.length > 3 && ` · ${warnings.length - 3} more warnings`}
        </p>
      )}
    </section>
  )
}

const QueryPackSettings: React.FC<QueryPackSettingsProps> = ({
  paletteEnabled,
  menuEnabled,
  paletteScope,
  onPaletteToggle,
  onMenuToggle,
  onPaletteScopeChange
}) => {
  const [sources, setSources] = useState<PackSource[]>([])
  const [outcomes, setOutcomes] = useState<Record<string, Outcome>>({})
  const [busy, setBusy] = useState(false)
  const [newUrl, setNewUrl] = useState("")
  const [newLabel, setNewLabel] = useState("")
  const [newToken, setNewToken] = useState("")
  const [newDialects, setNewDialects] = useState<string[]>([])
  const [error, setError] = useState("")

  const technologies = useMemo<Technology[]>(
    () =>
      [...bundledDialectMap().values()]
        .map((dialect) => ({
          id: dialect.id,
          label: dialect.label,
          vendors: dialect.vendors ?? []
        }))
        .sort((a, b) => a.id.localeCompare(b.id)),
    []
  )

  const call = useCallback(async (body: unknown) => {
    setBusy(true)
    try {
      const response = await sendToBackground<
        unknown,
        { sources?: PackSource[]; outcomes?: Outcome[]; error?: string }
      >({ name: "query-sources", body })
      setError(response?.error ?? "")
      if (response?.sources) setSources(response.sources)
      if (response?.outcomes) {
        setOutcomes((previous) => {
          const next = { ...previous }
          for (const outcome of response.outcomes!) {
            next[outcome.sourceId] = outcome
          }
          return next
        })
      }
      return response
    } finally {
      setBusy(false)
    }
  }, [])

  useEffect(() => {
    void call({ action: "list" })
  }, [call])

  const rewrite = toRawPackUrl(newUrl)

  const handleAdd = async () => {
    if (!newUrl.trim()) return
    await call({
      action: "add",
      source: {
        url: newUrl.trim(),
        enabled: true,
        autoAcceptUpdates: true,
        label: newLabel.trim() || undefined,
        token: newToken.trim() || undefined,
        dialects: newDialects.length > 0 ? newDialects : undefined
      }
    })
    setNewUrl("")
    setNewLabel("")
    setNewToken("")
    setNewDialects([])
  }

  const renderList = () => {
    if (sources.length === 0) {
      return (
        <p className="rounded-xl border border-dashed border-socx-border-light px-3 py-3 text-xs text-socx-muted dark:border-socx-border-dark dark:text-socx-muted-dark">
          No source configured.
        </p>
      )
    }

    return (
      <div className="space-y-2">
        {sources.map((source) => {
          const outcome = outcomes[source.id]
          const status = outcome?.status ?? source.lastStatus ?? "never"
          return (
            <div
              key={source.id}
              className="space-y-2 rounded-xl border border-socx-border-light px-3 py-2 dark:border-socx-border-dark">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-sm font-semibold">
                    {source.label ?? source.url}
                    {source.builtIn && (
                      <span className="ml-2 rounded-full bg-socx-accent/20 px-2 py-0.5 text-[10px] uppercase tracking-[0.2em]">
                        built-in
                      </span>
                    )}
                    {isPlainHttpPackSourceUrl(source.url) && (
                      <span
                        title="Fetched in clear text: anyone on the network path can read or rewrite these queries."
                        className="ml-2 rounded-full bg-amber-500/20 px-2 py-0.5 text-[10px] uppercase tracking-[0.2em] text-amber-700 dark:text-amber-300">
                        not encrypted
                      </span>
                    )}
                  </p>
                  <p className="break-all text-[11px] text-socx-muted dark:text-socx-muted-dark">
                    {source.url}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    className={buttonClass}
                    onClick={() =>
                      call({
                        action: "update",
                        id: source.id,
                        patch: { enabled: !source.enabled }
                      })
                    }>
                    {source.enabled ? "Disable" : "Enable"}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    className={buttonClass}
                    onClick={() => call({ action: "refresh", id: source.id })}>
                    <ArrowPathIcon className="h-3.5 w-3.5" />
                    Refresh
                  </button>
                  {status === "changed" && (
                    <button
                      type="button"
                      disabled={busy}
                      className={buttonClass}
                      onClick={() =>
                        call({
                          action: "refresh",
                          id: source.id,
                          acceptChange: true
                        })
                      }>
                      <CheckCircleIcon className="h-3.5 w-3.5" />
                      Accept change
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={busy}
                    className={`${buttonClass} text-socx-danger`}
                    onClick={() => call({ action: "remove", id: source.id })}>
                    <TrashIcon className="h-3.5 w-3.5" />
                    {source.builtIn ? "Turn off" : "Remove"}
                  </button>
                </div>
              </div>

              <TechnologyPicker
                technologies={technologies}
                selected={source.dialects ?? []}
                disabled={busy}
                onChange={(dialects) =>
                  call({
                    action: "update",
                    id: source.id,
                    patch: { dialects }
                  })
                }
              />

              <div className="flex items-center justify-between gap-3 rounded-xl border border-socx-border-light bg-white/60 px-3 py-2 dark:border-socx-border-dark dark:bg-socx-panel/30">
                <div>
                  <p className="text-xs font-semibold">
                    Automatically accept updates
                  </p>
                  <p className="text-[11px] text-socx-muted dark:text-socx-muted-dark">
                    Valid upstream changes replace the local copy immediately.
                    Turn this off to review each change first.
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-label={`Automatically accept updates for ${source.label ?? source.url}`}
                  aria-checked={source.autoAcceptUpdates !== false}
                  disabled={busy}
                  onClick={() =>
                    call({
                      action: "update",
                      id: source.id,
                      patch: {
                        autoAcceptUpdates: source.autoAcceptUpdates === false
                      }
                    })
                  }
                  className={`relative inline-flex h-7 w-12 shrink-0 items-center rounded-full border transition ${
                    source.autoAcceptUpdates !== false
                      ? "border-socx-accent bg-socx-accent/90"
                      : "border-socx-border-light bg-white dark:border-socx-border-dark dark:bg-socx-panel"
                  } disabled:cursor-not-allowed disabled:opacity-40`}>
                  <span
                    className={`inline-block h-5 w-5 rounded-full bg-white shadow transition ${
                      source.autoAcceptUpdates !== false
                        ? "translate-x-5"
                        : "translate-x-1"
                    }`}
                  />
                </button>
              </div>

              <p
                className={`text-[11px] ${STATUS_TONE[status] ?? STATUS_TONE.never}`}>
                {status === "ok" &&
                  `${outcome?.packCount ?? source.packCount ?? 0} packs loaded${
                    source.lastFetched
                      ? ` · ${new Date(source.lastFetched).toLocaleString()}`
                      : ""
                  }`}
                {status === "changed" &&
                  "An update is waiting for review because automatic acceptance is off."}
                {(status === "error" || status === "html") &&
                  (outcome?.message ?? "Last refresh failed.")}
                {status === "ok" && outcome?.message && ` · ${outcome.message}`}
                {status === "never" && "Never fetched."}
                {!source.enabled && " · disabled"}
              </p>
            </div>
          )
        })}
      </div>
    )
  }

  return (
    <section className={`${cardClass} space-y-5`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className={labelClass}>Query packs</p>
          <p className="mt-1 text-sm text-socx-muted dark:text-socx-muted-dark">
            Turn a list of indicators into the query your platform expects, and
            keep a library of hunting queries that need no indicator at all.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className={buttonClass}
            onClick={() =>
              chrome.tabs.create({
                url: chrome.runtime.getURL("tabs/query-workspace.html")
              })
            }>
            <MagnifyingGlassIcon className="h-3.5 w-3.5" />
            Query workspace
          </button>
          <a
            href={QUERY_PACK_REPOSITORY}
            target="_blank"
            rel="noreferrer"
            className={buttonClass}>
            <ArrowTopRightOnSquareIcon className="h-3.5 w-3.5" />
            Community packs
          </a>
        </div>
      </div>

      <PersonalQueries technologies={technologies} />

      <div className="grid gap-3 md:grid-cols-2">
        {[
          {
            id: "palette",
            title: "Query palette",
            helper:
              "Opens only when you ask for it: keyboard shortcut, context menu, or the SOCx UI.",
            enabled: paletteEnabled,
            onToggle: () => onPaletteToggle(!paletteEnabled)
          },
          {
            id: "menu",
            title: "Query context menu",
            helper:
              "Adds an Insert query submenu inside text fields, filtered by the console you are on.",
            enabled: menuEnabled,
            onToggle: () => onMenuToggle(!menuEnabled)
          }
        ].map((row) => (
          <div
            key={row.id}
            className="flex items-center justify-between rounded-xl border border-socx-border-light bg-white/80 px-4 py-3 dark:border-socx-border-dark dark:bg-socx-panel/50">
            <div>
              <p className="text-sm font-semibold">{row.title}</p>
              <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                {row.helper}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={row.enabled}
              onClick={row.onToggle}
              className={`relative inline-flex h-7 w-12 items-center rounded-full border transition ${
                row.enabled
                  ? "border-socx-accent bg-socx-accent/90"
                  : "border-socx-border-light bg-white dark:border-socx-border-dark dark:bg-socx-panel"
              }`}>
              <span
                className={`inline-block h-5 w-5 rounded-full bg-white shadow transition ${
                  row.enabled ? "translate-x-5" : "translate-x-1"
                }`}
              />
            </button>
          </div>
        ))}
      </div>

      <div className="flex flex-col gap-2 rounded-xl border border-socx-border-light bg-white/80 px-4 py-3 dark:border-socx-border-dark dark:bg-socx-panel/50 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-sm font-semibold">Which packs the palette shows</p>
          <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
            Matching keeps a Splunk query from appearing on the Defender
            console. Your own templates are always available.
          </p>
        </div>
        <select
          value={paletteScope}
          onChange={(event) =>
            onPaletteScopeChange(event.target.value as "matched" | "all")
          }
          className="rounded-lg border border-socx-border-light bg-white/85 px-3 py-2 text-sm dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white">
          <option value="matched">Only the recognised console</option>
          <option value="all">Every pack, everywhere</option>
        </select>
      </div>

      <div className="space-y-3">
        <div>
          <p className="text-sm font-semibold">
            Query sources
            <span className="ml-2 rounded-full bg-black/5 px-2 py-0.5 text-[11px] tabular-nums dark:bg-white/10">
              {sources.length}
            </span>
          </p>
          <p className="mt-1 text-xs text-socx-muted dark:text-socx-muted-dark">
            Each source can provide IOC queries, indicator-free hunting queries,
            or both from the same catalogue.
          </p>
        </div>
        {renderList()}

        <div className="space-y-2 rounded-xl border border-socx-border-light p-4 dark:border-socx-border-dark">
          <p className="text-sm font-semibold">Add query packs from a link</p>
          <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
            Paste a repository README, a Markdown collection, a query file such
            as .kql or .spl, or a SOCx JSON pack or catalogue. GitHub and GitLab
            file links are rewritten to raw URLs. For plain text or unlabelled
            Markdown blocks, pick one technology below.
          </p>
          <div className="grid gap-2 md:grid-cols-3">
            <input
              className={`${inputClass} md:col-span-2`}
              placeholder="https://github.com/org/repo"
              value={newUrl}
              onChange={(event) => setNewUrl(event.target.value)}
            />
            <input
              className={inputClass}
              placeholder="Label (optional)"
              value={newLabel}
              onChange={(event) => setNewLabel(event.target.value)}
            />
            <input
              className={`${inputClass} md:col-span-2`}
              placeholder="Access token for a private repository (optional)"
              type="password"
              value={newToken}
              onChange={(event) => setNewToken(event.target.value)}
            />
            <button
              type="button"
              disabled={busy || !newUrl.trim()}
              onClick={handleAdd}
              className="inline-flex items-center justify-center gap-2 rounded-full bg-socx-accent px-4 py-2 text-sm font-semibold text-socx-ink transition hover:bg-socx-accent-strong disabled:cursor-not-allowed disabled:opacity-50">
              <PlusCircleIcon className="h-4 w-4" />
              Add source
            </button>
          </div>
          <TechnologyPicker
            technologies={technologies}
            selected={newDialects}
            disabled={busy}
            onChange={setNewDialects}
          />
          {rewrite.rewritten && (
            <p className="text-[11px] text-socx-muted dark:text-socx-muted-dark">
              {rewrite.reason}: <span className="break-all">{rewrite.url}</span>
            </p>
          )}
          {isPlainHttpPackSourceUrl(rewrite.url) && (
            <p className="text-[11px] text-amber-600 dark:text-amber-400">
              This source is fetched in clear text. Anyone on the network path
              can read the queries and replace them with their own
              {newToken.trim()
                ? ", and the access token is sent unencrypted as well"
                : ""}{" "}
              — prefer HTTPS whenever the server offers it.
            </p>
          )}
          {error && <p className="text-xs text-socx-danger">{error}</p>}
        </div>
      </div>
    </section>
  )
}

export default QueryPackSettings

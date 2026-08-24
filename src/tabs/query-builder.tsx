import {
  ArrowDownTrayIcon,
  ArrowPathIcon,
  ClipboardDocumentListIcon,
  PlusCircleIcon,
  TrashIcon
} from "@heroicons/react/24/outline"
import React, { useCallback, useEffect, useMemo, useState } from "react"

import { sendToBackground } from "@plasmohq/messaging"

import "../styles/tailwind.css"

import { writeIntelClipboardText } from "../utility/clipboard"
import {
  buildPack,
  importPackIntoLibrary,
  suggestTemplateId,
  type UserQueryTemplate
} from "../utility/query/builder"
import { buildGroupTree } from "../utility/query/groups"
import type {
  BindableIocType,
  PackKind,
  QueryPack
} from "../utility/query/packSchema"
import { BINDABLE_IOC_TYPES } from "../utility/query/packSchema"
import { readUserLibrary, writeUserLibrary } from "../utility/query/registry"
import {
  BUNDLED_DIALECTS,
  bundledDialectMap,
  renderTemplate,
  toBindableType
} from "../utility/query/render"
import { ensureIsDarkMode, persistIsDarkMode } from "../utility/theme"
import { extractIOCs, identifyIOC } from "../utility/utils"

const card =
  "rounded-lg border border-socx-border-light bg-white/90 p-5 dark:border-socx-border-dark dark:bg-socx-night-soft/80"
const label =
  "text-xs font-semibold uppercase text-socx-muted dark:text-socx-muted-dark"
const input =
  "w-full rounded-lg border border-socx-border-light bg-white/90 px-3 py-2 text-sm text-socx-ink outline-none transition focus:border-socx-accent focus:ring-2 focus:ring-socx-accent/40 dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white"
const button =
  "inline-flex items-center justify-center gap-2 rounded-md border border-socx-border-light px-3 py-2 text-sm font-semibold text-socx-ink transition hover:border-socx-accent hover:text-socx-accent disabled:cursor-not-allowed disabled:opacity-40 dark:border-socx-border-dark dark:text-white"
const primaryButton =
  "inline-flex items-center justify-center gap-2 rounded-md bg-socx-accent px-4 py-2 text-sm font-semibold text-socx-ink transition hover:bg-socx-accent-strong disabled:cursor-not-allowed disabled:opacity-50"

const FormField = ({
  label,
  detail,
  required = false,
  children
}: {
  label: string
  detail?: string
  required?: boolean
  children: React.ReactNode
}) => (
  <label className="flex min-w-0 flex-col gap-1.5">
    <span className="flex items-baseline justify-between gap-2 text-xs font-semibold">
      <span>
        {label}
        {required && <span className="text-socx-danger"> *</span>}
      </span>
      {detail && (
        <span className="text-right text-[11px] font-normal text-socx-muted dark:text-socx-muted-dark">
          {detail}
        </span>
      )}
    </span>
    {children}
  </label>
)

const SAMPLE_INDICATORS = "203.0.113.10\nevil.example.com\n" + "a".repeat(64)

const emptyDraft = (): UserQueryTemplate => {
  const now = new Date().toISOString()
  return {
    id: "",
    name: "",
    description: "",
    dialect: "kql",
    kind: "ioc",
    group: "",
    body: "",
    byType: {},
    variables: [],
    createdAt: now,
    updatedAt: now
  }
}

const QueryBuilder = () => {
  const [isDarkMode, setIsDarkMode] = useState(true)
  const [library, setLibrary] = useState<UserQueryTemplate[]>([])
  const [draft, setDraft] = useState<UserQueryTemplate>(emptyDraft)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [sampleText, setSampleText] = useState(SAMPLE_INDICATORS)
  const [message, setMessage] = useState("")
  const [remotePacks, setRemotePacks] = useState<QueryPack[]>([])

  const dialects = useMemo(() => bundledDialectMap(), [])

  useEffect(() => {
    const load = async () => {
      setLibrary(await readUserLibrary())
      const dark = await ensureIsDarkMode()
      setIsDarkMode(dark)
      document.body.className = dark ? "dark-mode" : "light-mode"
      try {
        const response = await sendToBackground<
          unknown,
          { packs?: QueryPack[] }
        >({ name: "query-library", body: {} })
        setRemotePacks(response?.packs ?? [])
      } catch {
        setRemotePacks([])
      }
    }
    void load()
  }, [])

  useEffect(() => {
    persistIsDarkMode(isDarkMode)
    document.body.className = isDarkMode ? "dark-mode" : "light-mode"
  }, [isDarkMode])

  const persist = useCallback(async (next: UserQueryTemplate[]) => {
    setLibrary(next)
    await writeUserLibrary(next)
  }, [])

  const sampleIndicators = useMemo(() => {
    const values = extractIOCs(sampleText) ?? []
    return values
      .map((value) => {
        const type = toBindableType(identifyIOC(value), value)
        return type ? { value, type } : null
      })
      .filter((entry): entry is { value: string; type: BindableIocType } =>
        Boolean(entry)
      )
  }, [sampleText])

  // Live preview: the draft is wrapped in a throwaway pack so it goes through
  // exactly the same validation and rendering path as a published one.
  const preview = useMemo(() => {
    if (!draft.body.trim() || !draft.name.trim()) {
      return { queries: [] as string[], errors: [] as string[] }
    }
    const candidate: UserQueryTemplate = {
      ...draft,
      id: draft.id || suggestTemplateId(draft.name)
    }
    const built = buildPack(
      [candidate],
      candidate.kind,
      { id: "preview", name: "Preview" },
      { knownDialects: new Set(dialects.keys()) }
    )
    if (!built.ok) {
      return {
        queries: [],
        errors: built.errors.map((error) => error.message)
      }
    }
    const outcome = renderTemplate({
      template: built.pack.templates[0],
      pack: built.pack,
      dialects,
      indicators: sampleIndicators
    })
    return {
      queries: outcome.queries.map((query) => query.text),
      errors: outcome.errors
    }
  }, [dialects, draft, sampleIndicators])

  const handleSave = useCallback(async () => {
    if (!draft.name.trim() || !draft.body.trim()) {
      setMessage("A template needs a name and a body.")
      return
    }
    const id =
      editingId ??
      suggestTemplateId(
        draft.name,
        library.map((template) => template.id)
      )
    const now = new Date().toISOString()
    const entry: UserQueryTemplate = { ...draft, id, updatedAt: now }
    const validation = buildPack(
      [entry],
      entry.kind,
      { id: "saved-query", name: "Saved query" },
      { knownDialects: new Set(dialects.keys()) }
    )
    if (!validation.ok) {
      setMessage(validation.errors.map((error) => error.message).join(" · "))
      return
    }
    const next = editingId
      ? library.map((template) =>
          template.id === editingId ? entry : template
        )
      : [...library, entry]
    await persist(next)
    setDraft(emptyDraft())
    setEditingId(null)
    setMessage(editingId ? "Template updated." : "Template saved.")
  }, [dialects, draft, editingId, library, persist])

  const handleExport = useCallback(
    (kind: PackKind) => {
      const built = buildPack(
        library,
        kind,
        {
          id: `my-${kind}-queries`,
          name: kind === "ioc" ? "My IOC queries" : "My hunting queries",
          description: "Exported from SOCx."
        },
        { knownDialects: new Set(dialects.keys()) }
      )
      if (!built.ok) {
        setMessage(built.errors.map((error) => error.message).join(" · "))
        return
      }
      const blob = new Blob([built.json], { type: "application/json" })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement("a")
      anchor.href = url
      anchor.download = `socx-${kind}-pack.json`
      anchor.click()
      URL.revokeObjectURL(url)
      setMessage(`Exported ${built.pack.templates.length} ${kind} templates.`)
    },
    [dialects, library]
  )

  const handleImport = useCallback(
    (file: File | undefined) => {
      if (!file) return
      const reader = new FileReader()
      reader.onload = async (event) => {
        try {
          const parsed = JSON.parse(String(event.target?.result ?? ""))
          const result = importPackIntoLibrary(parsed, library, {
            knownDialects: new Set(dialects.keys())
          })
          if (result.errors.length > 0) {
            setMessage(result.errors.map((error) => error.message).join(" · "))
            return
          }
          await persist([...library, ...result.templates])
          setMessage(`Imported ${result.templates.length} templates.`)
        } catch (error) {
          setMessage("That file is not a valid pack.")
        }
      }
      reader.readAsText(file)
    },
    [dialects, library, persist]
  )

  const setBinding = (type: BindableIocType, key: string, value: string) => {
    setDraft((previous) => {
      const byType = { ...(previous.byType ?? {}) }
      const binding = { ...(byType[type] ?? {}) }
      if (value) {
        ;(binding as Record<string, string>)[key] = value
      } else {
        delete (binding as Record<string, string>)[key]
      }
      if (Object.keys(binding).length === 0) {
        delete byType[type]
      } else {
        byType[type] = binding
      }
      return { ...previous, byType }
    })
  }

  const toggleType = (type: BindableIocType) => {
    setDraft((previous) => {
      const byType = { ...(previous.byType ?? {}) }
      if (byType[type]) {
        delete byType[type]
      } else {
        byType[type] = { field: "", op: "" }
      }
      return { ...previous, byType }
    })
  }

  const updateVariable = (
    index: number,
    patch: Partial<NonNullable<UserQueryTemplate["variables"]>[number]>
  ) => {
    setDraft((previous) => {
      const variables = [...(previous.variables ?? [])]
      variables[index] = { ...variables[index], ...patch }
      return { ...previous, variables }
    })
  }

  const addVariable = () => {
    setDraft((previous) => ({
      ...previous,
      variables: [
        ...(previous.variables ?? []),
        {
          id: `variable-${(previous.variables?.length ?? 0) + 1}`,
          label: "Variable"
        }
      ]
    }))
  }

  const remoteTree = useMemo(() => buildGroupTree(remotePacks), [remotePacks])
  const remoteTemplateCount = useMemo(
    () => remotePacks.reduce((total, pack) => total + pack.templates.length, 0),
    [remotePacks]
  )

  return (
    <div className="min-h-screen bg-socx-cloud px-4 py-6 font-inter text-socx-ink dark:bg-socx-night dark:text-white">
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-6">
        <header className={card}>
          <p className={label}>SOCx</p>
          <h1 className="mt-1 text-2xl font-semibold">Query rule builder</h1>
          <p className="text-sm text-socx-muted dark:text-socx-muted-dark">
            Compose a template, preview it against sample indicators, then
            export it as a pack your team — or the community repository — can
            load.
          </p>
          <p className="mt-2 text-xs text-socx-muted dark:text-socx-muted-dark">
            {remotePacks.length} packs loaded · {remoteTemplateCount} templates
            available · {remoteTree.length} top level groups
          </p>
        </header>

        {message && (
          <div
            role="status"
            className="rounded-lg border border-socx-border-light bg-socx-cloud-soft/60 px-4 py-3 text-sm dark:border-socx-border-dark dark:bg-socx-panel/50">
            {message}
          </div>
        )}

        <div className="grid gap-6 lg:grid-cols-2">
          <section className={`${card} space-y-5`}>
            <div>
              <p className={label}>Query definition</p>
              <h2 className="mt-1 text-lg font-semibold">
                {editingId ? "Edit query" : "Create a query"}
              </h2>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <FormField
                  label="Query name"
                  detail="Shown in the library"
                  required>
                  <input
                    className={input}
                    placeholder="Suspicious PowerShell activity"
                    value={draft.name}
                    onChange={(event) =>
                      setDraft((previous) => ({
                        ...previous,
                        name: event.target.value
                      }))
                    }
                  />
                </FormField>
              </div>

              <div className="sm:col-span-2">
                <FormField label="Description" detail="Optional">
                  <input
                    className={input}
                    placeholder="What this query finds"
                    value={draft.description ?? ""}
                    onChange={(event) =>
                      setDraft((previous) => ({
                        ...previous,
                        description: event.target.value
                      }))
                    }
                  />
                </FormField>
              </div>

              <FormField label="Query type">
                <select
                  className={input}
                  value={draft.kind}
                  onChange={(event) =>
                    setDraft((previous) => ({
                      ...previous,
                      kind: event.target.value as PackKind,
                      byType:
                        event.target.value === "standard" ? {} : previous.byType
                    }))
                  }>
                  <option value="ioc">Indicator query</option>
                  <option value="standard">Standalone query</option>
                </select>
              </FormField>

              <FormField label="Query language">
                <select
                  className={input}
                  value={draft.dialect}
                  onChange={(event) =>
                    setDraft((previous) => ({
                      ...previous,
                      dialect: event.target.value
                    }))
                  }>
                  {BUNDLED_DIALECTS.map((dialect) => (
                    <option key={dialect.id} value={dialect.id}>
                      {dialect.label}
                    </option>
                  ))}
                </select>
              </FormField>

              <div className="sm:col-span-2">
                <FormField label="Library group" detail="Optional">
                  <input
                    className={input}
                    placeholder="endpoint/powershell"
                    value={draft.group ?? ""}
                    onChange={(event) =>
                      setDraft((previous) => ({
                        ...previous,
                        group: event.target.value
                      }))
                    }
                  />
                </FormField>
              </div>
            </div>

            {draft.kind === "ioc" && (
              <div className="space-y-3 border-t border-socx-border-light pt-5 dark:border-socx-border-dark">
                <div>
                  <p className="text-sm font-semibold">Indicator bindings</p>
                  <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                    Select the IOC types accepted by this query.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {BINDABLE_IOC_TYPES.map((type) => (
                    <button
                      type="button"
                      key={type}
                      onClick={() => toggleType(type)}
                      className={`socx-chip ${
                        draft.byType?.[type]
                          ? "socx-chip-active"
                          : "border-socx-border-light bg-white/90 dark:border-socx-border-dark dark:bg-socx-panel/40"
                      }`}
                      aria-pressed={Boolean(draft.byType?.[type])}>
                      {type}
                    </button>
                  ))}
                </div>
                {Object.keys(draft.byType ?? {}).length > 0 && (
                  <div className="overflow-hidden rounded-lg border border-socx-border-light dark:border-socx-border-dark">
                    {Object.keys(draft.byType ?? {}).map((rawType) => {
                      const type = rawType as BindableIocType
                      const binding = draft.byType?.[type] ?? {}
                      return (
                        <div
                          key={type}
                          className="grid gap-3 border-b border-socx-border-light p-3 last:border-b-0 dark:border-socx-border-dark sm:grid-cols-[7rem_1fr_1fr_1fr]">
                          <div>
                            <span className="text-[11px] text-socx-muted dark:text-socx-muted-dark">
                              IOC type
                            </span>
                            <p className="text-sm font-semibold">{type}</p>
                          </div>
                          <FormField label="Field">
                            <input
                              className={input}
                              placeholder="RemoteIP"
                              value={binding.field ?? ""}
                              onChange={(event) =>
                                setBinding(type, "field", event.target.value)
                              }
                            />
                          </FormField>
                          <FormField label="Operator">
                            <input
                              className={input}
                              placeholder="in"
                              value={binding.op ?? ""}
                              onChange={(event) =>
                                setBinding(type, "op", event.target.value)
                              }
                            />
                          </FormField>
                          <FormField label="Table" detail="Optional">
                            <input
                              className={input}
                              placeholder="DeviceNetworkEvents"
                              value={binding.table ?? ""}
                              onChange={(event) =>
                                setBinding(type, "table", event.target.value)
                              }
                            />
                          </FormField>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            )}

            <div className="space-y-3 border-t border-socx-border-light pt-5 dark:border-socx-border-dark">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <p className="text-sm font-semibold">Query variables</p>
                  <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
                    Optional inputs referenced as {"{{var:id}}"}.
                  </p>
                </div>
                <button type="button" className={button} onClick={addVariable}>
                  <PlusCircleIcon className="h-4 w-4" />
                  Add variable
                </button>
              </div>
              {(draft.variables ?? []).map((variable, index) => (
                <div
                  key={index}
                  className="rounded-lg border border-socx-border-light p-3 dark:border-socx-border-dark">
                  <div className="mb-3 flex items-center justify-between gap-2">
                    <p className="text-xs font-semibold">
                      Variable {index + 1}
                    </p>
                    <button
                      type="button"
                      className="rounded-md p-2 text-socx-danger transition hover:bg-rose-500/10 focus:outline-none focus:ring-2 focus:ring-socx-accent/40"
                      title={`Remove variable ${index + 1}`}
                      aria-label={`Remove variable ${index + 1}`}
                      onClick={() =>
                        setDraft((previous) => ({
                          ...previous,
                          variables: (previous.variables ?? []).filter(
                            (_entry, variableIndex) => variableIndex !== index
                          )
                        }))
                      }>
                      <TrashIcon className="h-4 w-4" />
                    </button>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <FormField
                      label="Variable ID"
                      detail="Used in the query"
                      required>
                      <input
                        className={input}
                        placeholder="time-range"
                        value={variable.id}
                        onChange={(event) =>
                          updateVariable(index, { id: event.target.value })
                        }
                      />
                    </FormField>
                    <FormField label="Display label" required>
                      <input
                        className={input}
                        placeholder="Time range"
                        value={variable.label}
                        onChange={(event) =>
                          updateVariable(index, { label: event.target.value })
                        }
                      />
                    </FormField>
                    <FormField label="Input control">
                      <select
                        className={input}
                        value={variable.type ?? "text"}
                        onChange={(event) => {
                          if (event.target.value === "checkbox") {
                            updateVariable(index, {
                              type: "checkbox",
                              default:
                                variable.default === "true" ||
                                variable.default === "false"
                                  ? variable.default
                                  : "false",
                              options: undefined
                            })
                          } else {
                            updateVariable(index, { type: undefined })
                          }
                        }}>
                        <option value="text">Text or option list</option>
                        <option value="checkbox">On / off</option>
                      </select>
                    </FormField>
                    <FormField label="Default value" detail="Optional">
                      {variable.type === "checkbox" ? (
                        <select
                          className={input}
                          value={variable.default ?? "false"}
                          onChange={(event) =>
                            updateVariable(index, {
                              default: event.target.value
                            })
                          }>
                          <option value="false">Off</option>
                          <option value="true">On</option>
                        </select>
                      ) : (
                        <input
                          className={input}
                          placeholder="24h"
                          value={variable.default ?? ""}
                          onChange={(event) =>
                            updateVariable(index, {
                              default: event.target.value || undefined
                            })
                          }
                        />
                      )}
                    </FormField>
                    {variable.type !== "checkbox" && (
                      <div className="sm:col-span-2">
                        <FormField
                          label="Allowed options"
                          detail="Comma separated; optional">
                          <input
                            className={input}
                            placeholder="1h, 24h, 7d"
                            value={(variable.options ?? []).join(", ")}
                            onChange={(event) =>
                              updateVariable(index, {
                                options: event.target.value
                                  .split(",")
                                  .map((option) => option.trim())
                                  .filter(Boolean)
                              })
                            }
                          />
                        </FormField>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>

            <FormField
              label="Query body"
              detail="{{iocs}}, {{field}}, {{op}}, {{table}}, {{var:id}}"
              required>
              <textarea
                className={`${input} socx-scroll h-48 resize-y font-mono text-xs`}
                placeholder="DeviceNetworkEvents | where RemoteIP {{op}} ({{iocs}})"
                value={draft.body}
                onChange={(event) =>
                  setDraft((previous) => ({
                    ...previous,
                    body: event.target.value
                  }))
                }
              />
            </FormField>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={handleSave}
                className={primaryButton}>
                <PlusCircleIcon className="h-4 w-4" />
                {editingId ? "Update template" : "Save to my library"}
              </button>
              <button
                type="button"
                className={button}
                onClick={() => {
                  setDraft(emptyDraft())
                  setEditingId(null)
                }}>
                Clear
              </button>
            </div>
          </section>

          <section
            className={`${card} space-y-3 lg:sticky lg:top-6 lg:self-start`}>
            <div>
              <p className={label}>Live preview</p>
              <h2 className="mt-1 text-lg font-semibold">Rendered query</h2>
            </div>
            <FormField label="Sample indicators">
              <textarea
                className={`${input} socx-scroll h-24 resize-y font-mono text-xs`}
                value={sampleText}
                onChange={(event) => setSampleText(event.target.value)}
              />
            </FormField>
            <p className="text-xs text-socx-muted dark:text-socx-muted-dark">
              {sampleIndicators.length} sample indicators detected
            </p>

            {preview.errors.length > 0 && (
              <ul className="space-y-1 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
                {preview.errors.map((error) => (
                  <li key={error}>{error}</li>
                ))}
              </ul>
            )}

            {preview.queries.length === 0 ? (
              <p className="rounded-lg border border-dashed border-socx-border-light px-3 py-4 text-xs text-socx-muted dark:border-socx-border-dark dark:text-socx-muted-dark">
                Fill in a name and a body to see the rendered query.
              </p>
            ) : (
              preview.queries.map((query, index) => (
                <div key={index} className="space-y-2">
                  <pre className="socx-scroll whitespace-pre-wrap break-words rounded-lg bg-socx-cloud-soft/70 p-3 text-[11px] dark:bg-socx-panel/70">
                    {query}
                  </pre>
                  <button
                    type="button"
                    className={button}
                    onClick={() =>
                      writeIntelClipboardText(query, {
                        successMessage: "✔️ Query copied"
                      })
                    }>
                    <ClipboardDocumentListIcon className="h-4 w-4" />
                    Copy
                  </button>
                </div>
              ))
            )}
          </section>
        </div>

        <section className={`${card} space-y-3`}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className={label}>My library ({library.length})</p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className={button}
                onClick={() => handleExport("ioc")}>
                <ArrowDownTrayIcon className="h-4 w-4" />
                Export IOC pack
              </button>
              <button
                type="button"
                className={button}
                onClick={() => handleExport("standard")}>
                <ArrowDownTrayIcon className="h-4 w-4" />
                Export standard pack
              </button>
              <label className={`${button} cursor-pointer`}>
                <ArrowPathIcon className="h-4 w-4" />
                Import pack
                <input
                  type="file"
                  accept=".json"
                  className="hidden"
                  onChange={(event) => {
                    handleImport(event.target.files?.[0])
                    event.target.value = ""
                  }}
                />
              </label>
            </div>
          </div>

          {library.length === 0 ? (
            <p className="rounded-lg border border-dashed border-socx-border-light px-3 py-4 text-xs text-socx-muted dark:border-socx-border-dark dark:text-socx-muted-dark">
              Nothing saved yet. Templates saved here show up in the palette
              alongside the community packs.
            </p>
          ) : (
            <div className="space-y-2">
              {library.map((template) => (
                <div
                  key={template.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-socx-border-light px-3 py-2 dark:border-socx-border-dark">
                  <div className="min-w-0">
                    <p className="text-sm font-semibold">{template.name}</p>
                    <p className="text-[11px] uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
                      {template.dialect} · {template.kind} ·{" "}
                      {template.group || "uncategorised"}
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      className={button}
                      onClick={() => {
                        setDraft(template)
                        setEditingId(template.id)
                        setMessage(`Editing "${template.name}".`)
                      }}>
                      Edit
                    </button>
                    <button
                      type="button"
                      className={`${button} text-socx-danger`}
                      onClick={() =>
                        persist(
                          library.filter((entry) => entry.id !== template.id)
                        )
                      }>
                      <TrashIcon className="h-4 w-4" />
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}

export default QueryBuilder

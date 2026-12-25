import {
  QUERY_PACK_SCHEMA,
  validateQueryPack,
  type QueryPack,
  type QueryTemplate
} from "./packSchema"
import {
  INDICATOR_PLACEHOLDER,
  languageId,
  parameterId,
  scanMarkdown,
  slug,
  type MarkdownDocument,
  type ParameterDefinition
} from "./readableMarkdown"

const MAX_QUERIES = 200
export const MAX_QUERY_CHARS = 20_000
export const MAX_READABLE_PACK_CHARS = 512_000

const getExtension = (filename: string) =>
  filename.match(/\.([^./]+)$/)?.[1]?.toLowerCase()

export const readableFilenameKind = (
  filename: string,
  knownDialects: ReadonlySet<string>
): "markdown" | "query" | undefined => {
  const extension = getExtension(filename)
  if (!extension) return
  if (extension === "md" || extension === "markdown") return "markdown"
  if (extension === "txt" || knownDialects.has(languageId(extension))) {
    return "query"
  }
}

export const readablePackKind = (
  url: string,
  knownDialects: ReadonlySet<string>
) => readableFilenameKind(new URL(url).pathname, knownDialects)

type ReadablePackResult = {
  packs: QueryPack[]
  links: string[]
  warnings: string[]
}

// A backslash keeps literal brackets. Comparisons, type arguments and named
// regex groups have different boundaries and remain in the original query.
const PARAMETER =
  /(?<![\w<?\\])(?:(["'])<([a-z][a-z0-9_-]{0,62})(\|raw)?>\1|<([a-z][a-z0-9_-]{0,62})(\|raw)?>(?![=>]))|\\(<[a-z][a-z0-9_-]{0,62}>)/gi

export const parameterizeReadableQuery = (
  body: string,
  define: (id: string) => ParameterDefinition | undefined = () => undefined
) => {
  const variables: NonNullable<QueryPack["variables"]> = []
  const seen = new Set<string>()
  const text = body.replace(
    PARAMETER,
    (_match, quote, quotedName, quotedRaw, name, raw, literal) => {
      if (literal) return literal
      const label: string = quotedName ?? name
      const id = parameterId(label)
      if (!seen.has(id)) {
        seen.add(id)
        const definition = define(id)
        variables.push({
          ...definition,
          id,
          label: definition?.label ?? label
        })
      }
      // Only a quoted value brings quotes that replace the written ones.
      if (quotedRaw) return `${quote}{{var:${id}}}${quote}`
      return `{{var:${id}${raw ? "" : "|quote"}}}`
    }
  )
  return { text, variables }
}

/**
 * Variables belong to the pack, while a Markdown query may describe its own.
 * When two queries describe the same name differently, the second gets another
 * id, so that each keeps its own default.
 */
const shareVariables = (
  text: string,
  variables: NonNullable<QueryPack["variables"]>,
  shared: NonNullable<QueryPack["variables"]>
) => {
  // Field by field: the validator returns the same definition in another order.
  const signature = (variable: (typeof shared)[0]) =>
    JSON.stringify([
      variable.type,
      variable.default,
      variable.options,
      variable.description
    ])
  let body = text
  const used = variables.map((variable) => {
    let id = variable.id
    for (let suffix = 2; ; suffix += 1) {
      const existing = shared.find((entry) => entry.id === id)
      if (!existing || signature(existing) === signature(variable)) break
      id = `${variable.id.slice(0, 58)}-${suffix}`
    }
    if (id !== variable.id) {
      body = body.replaceAll(
        new RegExp(`\\{\\{var:${variable.id}(?=[|}])`, "g"),
        `{{var:${id}`
      )
    }
    return { ...variable, id }
  })
  return { body, variables: used }
}

const lineOf = (warning: string) =>
  Number(/^Line (\d+)/.exec(warning)?.[1] ?? Infinity)

export const parseReadablePack = (
  body: string,
  {
    filename,
    referenceUrl,
    id,
    knownDialects,
    fallbackDialect
  }: {
    filename: string
    referenceUrl?: string
    id: string
    knownDialects: Set<string>
    fallbackDialect?: string
  }
): ReadablePackResult => {
  const title = filename.replace(/\.[^.]+$/, "").replace(/%20|[_-]/g, " ")
  const markdown = readableFilenameKind(filename, knownDialects) === "markdown"
  if (body.length > MAX_READABLE_PACK_CHARS) {
    return {
      packs: [],
      links: [],
      warnings: ["Query file exceeds the size limit"]
    }
  }
  const read: MarkdownDocument = markdown
    ? scanMarkdown(body, knownDialects, fallbackDialect)
    : {
        title,
        metadata: {},
        groups: [],
        queries: [],
        links: [],
        warnings: []
      }
  if (!markdown) {
    const detected = languageId(getExtension(filename) ?? "")
    const dialect = knownDialects.has(detected) ? detected : fallbackDialect
    if (!dialect) {
      read.warnings.push(
        "Select a single technology to import a plain text query"
      )
    } else {
      read.queries.push({
        name: title,
        dialect,
        body,
        line: 1,
        details: {},
        parameter: () => undefined
      })
    }
  }
  if (read.queries.length > MAX_QUERIES) {
    read.warnings.push(`Only the first ${MAX_QUERIES} query blocks were read`)
  }

  const packs = new Map<string, QueryPack>()
  const reference = referenceUrl && new URL(referenceUrl)
  if (reference) {
    reference.search = ""
    reference.hash = ""
    reference.username = ""
    reference.password = ""
  }
  const queries = read.queries.slice(0, MAX_QUERIES)
  const packKey = (query: (typeof queries)[number]) =>
    INDICATOR_PLACEHOLDER.test(query.body)
      ? `${query.dialect}-ioc`
      : query.dialect

  // Written ids are claimed first: a generated one must never take their place.
  const ids = new Map<string, Set<string>>()
  const writtenIds = new Map<(typeof queries)[number], string>()
  for (const query of queries) {
    const taken = ids.get(packKey(query)) ?? new Set<string>()
    ids.set(packKey(query), taken)
    if (!query.id) continue
    const { value, line } = query.id
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(value)) {
      read.warnings.push(`Line ${line}: "${value}" is not a valid id`)
    } else if (taken.has(value)) {
      read.warnings.push(`Line ${line}: the id "${value}" is already used`)
    } else {
      taken.add(value)
      writtenIds.set(query, value)
    }
  }

  for (const query of queries) {
    const { dialect, line } = query
    const key = packKey(query)
    const name = query.name.slice(0, 160)
    const previous = packs.get(key)
    const parsed = parameterizeReadableQuery(query.body.trim(), query.parameter)
    if (!parsed.text || parsed.text.length > MAX_QUERY_CHARS) {
      read.warnings.push(`Line ${line}: empty or oversized query`)
      continue
    }
    const kind = key === dialect ? "standard" : "ioc"
    if (kind === "ioc" && !query.byType) {
      read.warnings.push(
        `Line ${line}: add an Indicator table that names the field of each type`
      )
      continue
    }
    const { body: text, variables } = shareVariables(
      parsed.text,
      parsed.variables,
      previous?.variables ?? []
    )
    const taken = ids.get(key)!
    let templateId = writtenIds.get(query)
    if (!templateId) {
      const baseId = slug(name, "query")
      templateId = baseId
      for (let suffix = 2; taken.has(templateId); suffix += 1) {
        templateId = `${baseId}-${suffix}`
      }
    }
    const template: QueryTemplate = {
      ...query.details,
      id: templateId,
      name,
      group: query.group,
      description: query.description,
      body: text,
      requiresIocs: kind === "ioc",
      byType: query.byType,
      reference:
        query.details.reference ?? (reference ? reference.href : undefined)
    }
    const result = validateQueryPack(
      {
        ...read.metadata,
        schema: QUERY_PACK_SCHEMA,
        id: `readable-${id}-${key}`,
        kind,
        name: (read.title || title || "Queries").slice(0, 120),
        dialect,
        variables,
        templates: [template]
      },
      { knownDialects }
    )
    if (!result.ok) {
      read.warnings.push(
        `Line ${line}: ${result.errors[0]?.message ?? "invalid query"}`
      )
      continue
    }
    taken.add(templateId)
    if (!previous) {
      packs.set(key, result.value)
    } else {
      previous.templates.push(result.value.templates[0])
      const merged = new Map(
        previous.variables?.map((variable) => [variable.id, variable])
      )
      for (const variable of result.value.variables ?? []) {
        if (!merged.has(variable.id)) merged.set(variable.id, variable)
      }
      previous.variables = merged.size > 0 ? [...merged.values()] : undefined
    }
  }

  // Each language gets the groups that its own queries use.
  for (const pack of packs.values()) {
    const used = new Set(pack.templates.map(({ group }) => group))
    const groups = read.groups.flatMap((group) => {
      const children = group.children?.filter((child) =>
        used.has(`${group.id}/${child.id}`)
      )
      if (!children?.length && !used.has(group.id)) return []
      return [{ ...group, children: children?.length ? children : undefined }]
    })
    if (groups.length > 0) pack.groups = groups
  }
  return {
    packs: [...packs.values()],
    links: read.links,
    warnings: read.warnings.sort((a, b) => lineOf(a) - lineOf(b))
  }
}

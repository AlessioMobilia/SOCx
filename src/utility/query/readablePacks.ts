import {
  QUERY_PACK_SCHEMA,
  validateQueryPack,
  type QueryPack,
  type QueryTemplate
} from "./packSchema"

const MAX_QUERIES = 200
export const MAX_QUERY_CHARS = 20_000
export const MAX_READABLE_PACK_CHARS = 512_000

const LANGUAGE_ALIASES = new Map([
  ["kusto", "kql"],
  ["splunk", "spl"],
  ["spl2", "spl"],
  ["es|ql", "esql"],
  ["es-ql", "esql"],
  ["kibana", "es-kql"],
  ["ps1", "powershell"],
  ["pwsh", "powershell"],
  ["yara-l", "yaral"]
])

const languageId = (name: string) => {
  const lower = name.toLowerCase()
  return LANGUAGE_ALIASES.get(lower) ?? lower
}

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

type Candidate = {
  name: string
  description?: string
  dialect: string
  body: string
  line: number
}

type ReadablePackResult = {
  packs: QueryPack[]
  links: string[]
  warnings: string[]
}

const slug = (value: string, fallback: string) =>
  value
    .normalize("NFKD")
    .toLowerCase()
    .replace(/\p{Diacritic}/gu, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 46)
    .replace(/-$/g, "") || fallback

// A backslash keeps literal brackets. Comparisons, type arguments and named
// regex groups have different boundaries and remain in the original query.
const PARAMETER =
  /(?<![\w<?\\])(?:(["'])<([a-z][a-z0-9_-]{0,62})(\|raw)?>\1|<([a-z][a-z0-9_-]{0,62})(\|raw)?>(?![=>]))|\\(<[a-z][a-z0-9_-]{0,62}>)/gi

export const parameterizeReadableQuery = (body: string) => {
  const variables: NonNullable<QueryPack["variables"]> = []
  const seen = new Set<string>()
  const text = body.replace(
    PARAMETER,
    (_match, _quote, quotedName, quotedRaw, name, raw, literal) => {
      if (literal) return literal
      const label: string = quotedName ?? name
      const id = label.toLowerCase().replaceAll("_", "-")
      if (!seen.has(id)) {
        seen.add(id)
        variables.push({ id, label })
      }
      return `{{var:${id}${raw || quotedRaw ? "" : "|quote"}}}`
    }
  )
  return { text, variables }
}

// A readable query never receives indicators, so these would render as an empty
// list: the query would run and quietly match nothing.
const INDICATOR_PLACEHOLDER = /\{\{\s*(?:iocs?|field|table|op)\s*[|}]/

const fencePattern = /^ {0,3}(`{3,}|~{3,})\s*([^\s]*)/
const headingPattern = /^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$/
const linkPattern = /(?<!!)\[([^\]\n]+)\]\(\s*(?:<([^>]+)>|([^\s)]+))\s*\)/g
const nonParagraph =
  /^(?:[-+*]\s|\d+[.)]\s|[>|<]|\[[^\]]+\]:|!?\[[^\]]+\]\([^)]*\)$|[-*_]{3,}$)/

const scanMarkdown = (
  body: string,
  knownDialects: ReadonlySet<string>,
  fallbackDialect?: string
) => {
  const candidates: Candidate[] = []
  const links: string[] = []
  const warnings: string[] = []
  let title = ""
  let heading = ""
  let description = ""
  let paragraphEnded = false
  let fence:
    | { marker: string; dialect?: string; start: number; description?: string }
    | undefined
  const lines = body.split(/\r?\n/)
  for (const [index, line] of lines.entries()) {
    const marker = fencePattern.exec(line)
    if (fence) {
      if (
        marker &&
        marker[1][0] === fence.marker[0] &&
        marker[1].length >= fence.marker.length &&
        line.trim() === marker[1]
      ) {
        if (fence.dialect) {
          candidates.push({
            name: heading || `Query at line ${fence.start + 1}`,
            description: fence.description,
            dialect: fence.dialect,
            body: lines.slice(fence.start + 1, index).join("\n"),
            line: fence.start + 1
          })
        }
        fence = undefined
        continue
      }

      // Recover at the next explicitly labelled query after a new heading.
      // Only a recognized fence can end a malformed block this way.
      const nextHeading = headingPattern.exec(lines[index - 1] ?? "")?.[1]
      const nextDialect = marker && languageId(marker[2])
      if (
        marker &&
        nextHeading &&
        nextDialect &&
        knownDialects.has(nextDialect)
      ) {
        if (fence.dialect)
          warnings.push(`Line ${fence.start + 1}: unclosed query block`)
        heading = nextHeading
        fence = { marker: marker[1], dialect: nextDialect, start: index }
      }
      continue
    }
    if (marker) {
      const name = languageId(marker[2])
      const dialect = marker[2] ? name : fallbackDialect
      fence = {
        marker: marker[1],
        dialect: dialect && knownDialects.has(dialect) ? dialect : undefined,
        start: index,
        description: description || undefined
      }
      description = ""
      paragraphEnded = false
      continue
    }
    const section = headingPattern.exec(line)?.[1]
    if (section) {
      heading = section
      if (!title) title = section
      description = ""
      paragraphEnded = false
    } else {
      const trimmed = line.trim()
      if (!trimmed || nonParagraph.test(trimmed)) {
        paragraphEnded ||= Boolean(description)
      } else if (!paragraphEnded && description.length < 2_000) {
        const prose = trimmed.replace(linkPattern, "$1")
        description = [description, prose]
          .filter(Boolean)
          .join(" ")
          .slice(0, 2_000)
      }
    }
    for (const match of line.matchAll(linkPattern)) {
      links.push(match[2] ?? match[3])
    }
  }
  if (fence?.dialect)
    warnings.push(`Line ${fence.start + 1}: unclosed query block`)
  return { title, candidates, links, warnings }
}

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
  const read = markdown
    ? scanMarkdown(body, knownDialects, fallbackDialect)
    : { title, candidates: [], links: [], warnings: [] }
  if (!markdown) {
    const detected = languageId(getExtension(filename) ?? "")
    const dialect = knownDialects.has(detected) ? detected : fallbackDialect
    if (!dialect) {
      read.warnings.push(
        "Select a single technology to import a plain text query"
      )
    } else {
      read.candidates.push({ name: title, dialect, body, line: 1 })
    }
  }
  if (read.candidates.length > MAX_QUERIES) {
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
  for (const candidate of read.candidates.slice(0, MAX_QUERIES)) {
    const { dialect } = candidate
    const name = candidate.name.slice(0, 160)
    const previous = packs.get(dialect)
    const baseId = slug(name, "query")
    let templateId = baseId
    for (
      let suffix = 2;
      previous?.templates.some((query) => query.id === templateId);
      suffix += 1
    ) {
      templateId = `${baseId}-${suffix}`
    }
    const { text, variables } = parameterizeReadableQuery(candidate.body.trim())
    if (!text || text.length > MAX_QUERY_CHARS) {
      read.warnings.push(`Line ${candidate.line}: empty or oversized query`)
      continue
    }
    if (INDICATOR_PLACEHOLDER.test(text)) {
      read.warnings.push(
        `Line ${candidate.line}: indicator queries need a JSON query pack`
      )
      continue
    }
    const template: QueryTemplate = {
      id: templateId,
      name,
      description: candidate.description,
      body: text,
      requiresIocs: false,
      reference: reference ? reference.href : undefined
    }
    const result = validateQueryPack(
      {
        schema: QUERY_PACK_SCHEMA,
        id: `readable-${id}-${dialect}`,
        kind: "standard",
        name: (read.title || title || "Queries").slice(0, 120),
        dialect,
        variables,
        templates: [template]
      },
      { knownDialects }
    )
    if (!result.ok) {
      read.warnings.push(
        `Line ${candidate.line}: ${result.errors[0]?.message ?? "invalid query"}`
      )
      continue
    }
    if (!previous) {
      packs.set(dialect, result.value)
    } else {
      previous.templates.push(result.value.templates[0])
      const merged = new Map(
        previous.variables?.map((variable) => [variable.id, variable])
      )
      for (const variable of result.value.variables ?? []) {
        if (!merged.has(variable.id)) merged.set(variable.id, variable)
      }
      previous.variables = [...merged.values()]
    }
  }
  return {
    packs: [...packs.values()],
    links: read.links,
    warnings: read.warnings
  }
}

// Reads the queries of a Markdown document. Everything except the labelled code
// block is optional: a document that carries more information gives a richer
// query, and one that does not is still imported.

import {
  BINDABLE_IOC_TYPES,
  type QueryGroup,
  type QueryPack,
  type QueryTemplate,
  type TypeBinding
} from "./packSchema"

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

export const languageId = (name: string) => {
  const lower = name.toLowerCase()
  return LANGUAGE_ALIASES.get(lower) ?? lower
}

export const slug = (value: string, fallback: string) =>
  value
    .normalize("NFKD")
    .toLowerCase()
    .replace(/\p{Diacritic}/gu, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 46)
    .replace(/-$/g, "") || fallback

/** `<User_Name>` and "User name" both name the parameter `user-name`. */
export const parameterId = (name: string) =>
  name
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, "-")

export type ParameterDefinition = Omit<
  NonNullable<QueryPack["variables"]>[number],
  "label"
> & { label?: string }

type Details = Partial<
  Pick<
    QueryTemplate,
    "tags" | "mitre" | "reference" | "excludePrivate" | "maxItems" | "open"
  >
>

type Table = { header: string[]; rows: { line: number; cells: string[] }[] }

type Section = {
  level: number
  title: string
  parent?: Section
  description?: string
  id?: { value: string; line: number }
  group?: { value: string; line: number }
  details: Details
  tables: Table[]
  hasBlock?: boolean
  /** Names a query, directly or through a "Query" or "KQL" subheading. */
  isQuery?: boolean
}

type MarkdownHeading = Pick<Section, "level" | "title">

type Block = {
  section: Section
  description?: string
  dialect: string
  body: string
  line: number
}

export type MarkdownQuery = {
  name: string
  id?: { value: string; line: number }
  description?: string
  dialect: string
  body: string
  line: number
  group?: string
  details: Details
  parameter: (id: string) => ParameterDefinition | undefined
  byType?: QueryTemplate["byType"]
}

export type MarkdownDocument = {
  title: string
  metadata: Partial<
    Pick<QueryPack, "vendor" | "author" | "version" | "license" | "match">
  >
  groups: QueryGroup[]
  queries: MarkdownQuery[]
  links: string[]
  warnings: string[]
}

const fencePattern = /^ {0,3}(`{3,}|~{3,})\s*([^\s]*)/
const matchHeading = (line: string) => {
  const [, marks, text] = /^ {0,3}(#{1,6})\s+(\S.*)$/.exec(line) ?? []
  if (!marks) return
  const title = text.trimEnd()
  return { level: marks.length, title: title.replace(/\s#+$/, "").trimEnd() }
}
export const linkPattern =
  /(?<!!)\[([^[\]\n]+)\]\(\s{0,9}(?:<([^<>]{1,2048})>|([^\s)<][^\s)]{0,2047}))\s{0,9}\)/g
const nonParagraph =
  /^(?:[-+*]\s|\d+[.)]\s|[>|<]|\[[^\]]+\]:|!?\[[^\]]+\]\([^)]*\)$|[-*_]{3,}$)/
const commentPattern = /^<!--\s*(id|group)\s*:(.+)-->$/i
const tableRule = /^\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?$/
const PARAMETERS_HEADING = /^(?:query )?param(?:eter)?s?$/i
const DESCRIPTION_HEADING = /^(?:description|summary|overview)$/i
const QUERY_HEADING = /^(?:the )?(?:quer(?:y|ies)|code|search)$/i
const ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/

const plainText = (value: string) =>
  value
    .replace(linkPattern, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/`([^`]+)`/g, "$1")

// ------------------------------------------------------------- front matter

const readFrontMatter = (lines: string[]) => {
  const metadata: MarkdownDocument["metadata"] = {}
  if (lines[0]?.trimEnd() !== "---") return { metadata, next: 0 }
  const end = lines.findIndex(
    (line, index) => index > 0 && /^---\s*$/.test(line)
  )
  const block = lines.slice(1, end)
  // A rule at the top of a document is not front matter.
  if (
    end < 2 ||
    block.some(
      (line) => line.trim() && !/^(?:[\w-]+\s*:|\s|- |#)/.test(line)
    ) ||
    !block.some((line) => /^[\w-]+\s*:/.test(line))
  ) {
    return { metadata, next: 0 }
  }
  const values = new Map<string, string>()
  for (const line of block) {
    const [, key, raw] = /^([\w-]+)\s*:\s*(.*)$/.exec(line) ?? []
    const value = raw?.trim().replace(/^(["'])(.*)\1$/, "$2")
    if (value) values.set(key.toLowerCase(), value)
  }
  for (const key of ["vendor", "author", "version", "license"] as const) {
    if (values.has(key)) metadata[key] = values.get(key)
  }
  const hostnames = values
    .get("hostnames")
    ?.replace(/^\[|\]$/g, "")
    .split(",")
    .map((host) => host.trim().replace(/^(["'])(.*)\1$/, "$2"))
    .filter(Boolean)
  if (hostnames?.length) {
    metadata.match = {
      hostnames,
      pathHint: values.get("path-hint"),
      note: values.get("console-note")
    }
  }
  return { metadata, next: end + 1 }
}

// ------------------------------------------------------------------- tables

const splitRow = (line: string) =>
  line
    .trim()
    .replace(/^\||(?<!\\)\|$/g, "")
    .split(/(?<!\\)\|/)
    .map((cell) => cell.trim().replaceAll("\\|", "|"))

const readTable = (lines: string[], start: number): Table | undefined => {
  const rule = lines[start + 1]?.trim() ?? ""
  if (
    !lines[start].includes("|") ||
    !rule.includes("|") ||
    !tableRule.test(rule)
  ) {
    return
  }
  const rows: Table["rows"] = []
  for (let index = start + 2; index < lines.length; index += 1) {
    const line = lines[index].trim()
    if (!line.includes("|") || fencePattern.test(line)) break
    rows.push({ line: index + 1, cells: splitRow(line) })
  }
  const header = splitRow(lines[start]).map((cell) =>
    plainText(cell).toLowerCase()
  )
  return { header, rows }
}

const cellReader = ({ header }: Table, cells: string[]) => {
  return (...names: string[]) => {
    const index = header.findIndex((column) => names.includes(column))
    return index < 0 ? "" : (cells[index] ?? "")
  }
}

/** The text of a cell; a bare dash is how people write "nothing". */
const cellText = (cell: string) =>
  /^[-–—]$/.test(cell) ? "" : cell.replace(/^`([^`]+)`$/, "$1")

const cellList = (cell: string) =>
  cell.includes("`")
    ? [...cell.matchAll(/`([^`]+)`/g)].map((match) => match[1])
    : cell
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean)

const SWITCH = new Map([
  ["on", "true"],
  ["true", "true"],
  ["off", "false"],
  ["false", "false"]
])

const readParameters = (tables: Table[]) => {
  const parameters = new Map<string, ParameterDefinition>()
  for (const table of tables) {
    if (!/^parameters?$/.test(table.header[0])) continue
    for (const { cells } of table.rows) {
      const cell = cellReader(table, cells)
      const id = parameterId(
        cellText(cells[0] ?? "").replace(/^<(.+?)(?:\|raw)?>$/, "$1")
      )
      if (!ID_PATTERN.test(id) || parameters.has(id)) continue
      const fallback = cellText(cell("default"))
      const choices = cell("choices", "options")
      const definition: ParameterDefinition = {
        id,
        label: plainText(cell("meaning", "label")).slice(0, 120) || undefined,
        description:
          plainText(cellText(cell("notes", "note", "description"))).slice(
            0,
            500
          ) || undefined
      }
      if (
        /^(?:on\s*\/\s*off|true\s*\/\s*false)$/i.test(choices.replace(/`/g, ""))
      ) {
        definition.type = "checkbox"
        definition.default = SWITCH.get(fallback.toLowerCase()) ?? "false"
      } else {
        // One entry is a remark such as "any number", not a list to pick from.
        const options = cellList(choices)
        if (options.length > 1) {
          if (fallback && !options.includes(fallback)) options.unshift(fallback)
          definition.options = options
        }
        definition.default = fallback || definition.options?.[0]
      }
      parameters.set(id, definition)
    }
  }
  return parameters
}

const readBindings = (tables: Table[], warnings: string[]) => {
  const byType: NonNullable<QueryTemplate["byType"]> = {}
  for (const table of tables) {
    if (!/^indicators?$/.test(table.header[0])) continue
    for (const { cells, line } of table.rows) {
      const cell = cellReader(table, cells)
      const binding: TypeBinding = {}
      for (const [key, names] of [
        ["table", ["table"]],
        ["field", ["field"]],
        ["op", ["operator", "op"]],
        ["suffix", ["suffix"]],
        ["note", ["note", "notes"]]
      ] as const) {
        const value = cell(...names)
        // Here a dash is meaningful: the comparison has no field, on purpose.
        if (value) binding[key] = cellText(value)
      }
      for (const name of cellList(cells[0] ?? "")) {
        const type = BINDABLE_IOC_TYPES.find(
          (known) => known.toLowerCase() === name.toLowerCase()
        )
        if (type) byType[type] = binding
        else warnings.push(`Line ${line}: unknown indicator type "${name}"`)
      }
    }
  }
  return Object.keys(byType).length > 0 ? byType : undefined
}

// ------------------------------------------------------------------ details

const MAX_DETAIL_CHARS = 4_000
const DETAIL_LINE =
  /^(?:[-*+]\s+)?(?:\*\*|__)?([A-Za-z][A-Za-z&; ]{1,40}?)(?:\*\*|__)?\s*:\s*(?:\*\*|__)?\s*(.+)$/

const DETAIL_KEYS: [RegExp, keyof Details][] = [
  [/^tags?$/, "tags"],
  [/^(?:mitre|(?:mitre )?att&(?:amp;)?ck)(?: (?:ids?|techniques?))?$/, "mitre"],
  [/^references?$/, "reference"],
  [/^private addresses$/, "excludePrivate"],
  [/^indicators per query$/, "maxItems"],
  [/^open in console$/, "open"]
]

const matchDetail = (line: string) => {
  if (line.length > MAX_DETAIL_CHARS) return
  const [, name, value] = DETAIL_LINE.exec(line) ?? []
  const key = DETAIL_KEYS.find(([pattern]) =>
    pattern.test(name?.toLowerCase() ?? "")
  )?.[1]
  return key && { key, value }
}

const readReference = (value: string) => {
  const link = [...value.matchAll(linkPattern)][0]
  let url = link
    ? (link[2] ?? link[3])
    : (/https?:\/\/[^\s<>]+/i.exec(value)?.[0] ?? "").replace(/[.,;]+$/, "")
  if (!link && url.endsWith(")") && !url.includes("(")) url = url.slice(0, -1)
  return /^https?:\/\//i.test(url) && URL.canParse(url) ? url : undefined
}

const readDetail = (
  key: keyof Details,
  value: string,
  line: number,
  warnings: string[]
): Details => {
  if (key === "tags") {
    const tags = new Map<string, string>()
    for (const item of value.split(/[,;]/)) {
      const tag = plainText(item).trim().replace(/^#/, "").slice(0, 80)
      if (tag && !tags.has(tag.toLowerCase())) tags.set(tag.toLowerCase(), tag)
    }
    return tags.size ? { tags: [...tags.values()].slice(0, 30) } : {}
  }
  if (key === "mitre") {
    const techniques = new Set<string>()
    for (const [id] of plainText(value).matchAll(/\bT\d[\d.]*\d/gi)) {
      if (/^T\d{4}(?:\.\d{3})?$/i.test(id)) techniques.add(id.toUpperCase())
      else warnings.push(`Line ${line}: "${id}" is not an ATT&CK technique`)
    }
    return techniques.size ? { mitre: [...techniques] } : {}
  }
  if (key === "reference") {
    const reference = readReference(value)
    return reference ? { reference } : {}
  }
  if (key === "excludePrivate") {
    return /^(?:ignored|excluded|skipped)\b/i.test(value)
      ? { excludePrivate: true }
      : {}
  }
  if (key === "maxItems") {
    const count = Number(value.trim())
    return Number.isInteger(count) && count > 0 ? { maxItems: count } : {}
  }
  return { open: value.trim().replace(/^`(.*)`$/, "$1") }
}

// ----------------------------------------------------------------- sections

const ancestors = (section?: Section): Section[] =>
  section ? [...ancestors(section.parent), section] : []

const parentOf = (section: Section) => section.parent ?? section

/** The heading that names the query, above a "Query" or "KQL" subheading. */
const ownerOf = (section: Section, knownDialects: ReadonlySet<string>) =>
  (section.parent?.level ?? 0) > 0 &&
  (QUERY_HEADING.test(section.title) ||
    knownDialects.has(languageId(section.title)))
    ? section.parent!
    : section

/**
 * Headings above a query become its menu path. The title of the document and
 * the headings of other queries do not. The palette has two levels, so deeper
 * headings only help the reader.
 */
const groupReader = (warnings: string[]) => {
  const groups: QueryGroup[] = []
  const paths = new Map<Section, { id: string; label: string }[]>()

  const entriesOf = (section: Section, above: { id: string }[]) => {
    const cached = paths.get(section)
    if (cached) return cached
    const labels = section.title
      .split(/\s+[›>»]\s+/)
      .map((label) => label.trim().slice(0, 80))
      .filter(Boolean)
    let ids: string[] | undefined
    if (section.group) {
      const { value, line } = section.group
      const written = value.split("/")
      const matches =
        written.every((id) => ID_PATTERN.test(id)) &&
        (written.length === labels.length ||
          (written.length === above.length + labels.length &&
            above.every(({ id }, index) => id === written[index])))
      if (matches) ids = written.slice(-labels.length)
      else {
        warnings.push(
          `Line ${line}: group "${value}" does not match its heading`
        )
      }
    }
    const entries = labels.map((label, index) => ({
      id: ids?.[index] ?? slug(label, `group-${paths.size + index + 1}`),
      label
    }))
    paths.set(section, entries)
    return entries
  }

  const read = (owner: Section) => {
    const path: { id: string; label: string }[] = []
    for (const section of ancestors(owner.parent)) {
      if (section.level < 2 || section.isQuery) continue
      path.push(...entriesOf(section, path))
    }
    const [parent, child] = path
    if (!parent) return
    let group = groups.find(({ id }) => id === parent.id)
    if (!group) {
      group = { ...parent, order: (groups.length + 1) * 10 }
      groups.push(group)
    }
    if (!child) return parent.id
    group.children ??= []
    if (!group.children.some(({ id }) => id === child.id)) {
      group.children.push({ ...child, order: (group.children.length + 1) * 10 })
    }
    return `${parent.id}/${child.id}`
  }
  return { groups, read }
}

// --------------------------------------------------------------------- scan

export const scanMarkdown = (
  text: string,
  knownDialects: ReadonlySet<string>,
  fallbackDialect?: string
): MarkdownDocument => {
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/)
  const { metadata, next } = readFrontMatter(lines)
  const root: Section = { level: 0, title: "", details: {}, tables: [] }
  const sections: Section[] = [root]
  const blocks: Block[] = []
  const links: string[] = []
  const warnings: string[] = []
  let title = ""
  let section = root
  let description = ""
  let paragraphEnded = false
  let inComment = false
  let detail:
    | { key: keyof Details; value: string; line: number; section: Section }
    | undefined
  let fence:
    | { marker: string; dialect?: string; start: number; description?: string }
    | undefined

  const finishDetail = () => {
    if (!detail) return
    const { key, value, line } = detail
    detail.section.details = {
      ...readDetail(key, value, line, warnings),
      ...detail.section.details
    }
    detail = undefined
  }

  const resetParagraph = () => {
    description = ""
    paragraphEnded = false
  }

  const openSection = ({ level, title: heading }: MarkdownHeading) => {
    if (!section.hasBlock) section.description ||= description || undefined
    let parent = section
    while (parent.level >= level) parent = parentOf(parent)
    section = {
      level,
      title: plainText(heading),
      parent,
      details: {},
      tables: []
    }
    sections.push(section)
    if (!title) title = section.title
    resetParagraph()
  }

  for (let index = next; index < lines.length; index += 1) {
    const line = lines[index]
    const marker = fencePattern.exec(line)
    if (fence) {
      if (
        marker &&
        marker[1][0] === fence.marker[0] &&
        marker[1].length >= fence.marker.length &&
        line.trim() === marker[1]
      ) {
        if (fence.dialect) {
          blocks.push({
            section,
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
      // Only a recognized fence can end a malformed block this way. A shorter
      // one is an example nested in a longer block, not the next query.
      const nextHeading = matchHeading(lines[index - 1] ?? "")
      const nextDialect = marker && languageId(marker[2])
      if (
        marker &&
        marker[1][0] === fence.marker[0] &&
        marker[1].length >= fence.marker.length &&
        nextHeading &&
        nextDialect &&
        knownDialects.has(nextDialect)
      ) {
        if (fence.dialect)
          warnings.push(`Line ${fence.start + 1}: unclosed query block`)
        openSection(nextHeading)
        section.hasBlock = true
        fence = { marker: marker[1], dialect: nextDialect, start: index }
      }
      continue
    }

    if (inComment) {
      inComment = !line.includes("-->")
      continue
    }
    if (marker) {
      finishDetail()
      const name = languageId(marker[2])
      const dialect = marker[2] ? name : fallbackDialect
      if (!section.hasBlock) section.description ||= description || undefined
      fence = {
        marker: marker[1],
        dialect: dialect && knownDialects.has(dialect) ? dialect : undefined,
        start: index,
        description: description || undefined
      }
      if (fence.dialect) section.hasBlock = true
      resetParagraph()
      continue
    }

    const heading = matchHeading(line)
    if (heading) {
      finishDetail()
      openSection(heading)
      for (const match of line.matchAll(linkPattern))
        links.push(match[2] ?? match[3])
      continue
    }

    const trimmed = line.trim()
    const comment = commentPattern.exec(trimmed)
    if (comment) {
      const key = comment[1].toLowerCase() as "id" | "group"
      section[key] ??= { value: comment[2].trim(), line: index + 1 }
      continue
    }
    if (line.lastIndexOf("<!--") > line.lastIndexOf("-->")) {
      inComment = true
      continue
    }

    for (const match of line.matchAll(linkPattern)) {
      links.push(match[2] ?? match[3])
    }

    const table = readTable(lines, index)
    if (table) {
      finishDetail()
      section.tables.push(table)
      paragraphEnded ||= Boolean(description)
      for (const row of lines.slice(index + 2, index + 2 + table.rows.length)) {
        for (const match of row.matchAll(linkPattern))
          links.push(match[2] ?? match[3])
      }
      index += table.rows.length + 1
      continue
    }

    const found = matchDetail(trimmed)
    if (found) {
      finishDetail()
      detail = { ...found, line: index + 1, section }
      paragraphEnded ||= Boolean(description)
      continue
    }
    if (detail && trimmed && /^(?: {2,}|\t)/.test(line)) {
      detail.value = `${detail.value} ${trimmed}`.slice(0, MAX_DETAIL_CHARS)
      continue
    }
    finishDetail()

    if (!trimmed || nonParagraph.test(trimmed)) {
      paragraphEnded ||= Boolean(description)
    } else if (!paragraphEnded && description.length < 2_000) {
      description = [description, plainText(trimmed)]
        .filter(Boolean)
        .join(" ")
        .slice(0, 2_000)
    }
  }
  finishDetail()
  if (!section.hasBlock) section.description ||= description || undefined
  if (fence?.dialect)
    warnings.push(`Line ${fence.start + 1}: unclosed query block`)

  // -------------------------------------------- put the pieces back together

  const owners = new Map<Block, Section>()
  for (const block of blocks) {
    const owner = ownerOf(block.section, knownDialects)
    owners.set(block, owner)
    owner.isQuery = true
    block.section.isQuery = true
  }

  // "Description", "Parameters" and "Details" subheadings describe the query
  // above them; a "Parameters" heading elsewhere describes its whole branch.
  for (const part of sections) {
    if (part.isQuery || !part.parent) continue
    if (PARAMETERS_HEADING.test(part.title)) {
      part.parent.tables.push(...part.tables)
    }
    const owner = ancestors(part.parent).findLast(({ isQuery }) => isQuery)
    if (!owner) continue
    owner.details = { ...part.details, ...owner.details }
    if (DESCRIPTION_HEADING.test(part.title)) {
      owner.description ||= part.description
    }
  }

  const parameters = new Map(
    sections.map((part) => [part, readParameters(part.tables)])
  )
  const { groups, read: readGroup } = groupReader(warnings)
  const queries = blocks.map((block): MarkdownQuery => {
    const { section: own, line } = block
    const owner = owners.get(block)!
    const scope = ancestors(own).reverse()
    const usesIndicators = INDICATOR_PLACEHOLDER.test(block.body)
    return {
      name: owner.title || `Query at line ${line}`,
      id: own.id ?? owner.id,
      description:
        own === owner
          ? (block.description ?? own.description)
          : (owner.description ?? block.description ?? own.description),
      dialect: block.dialect,
      body: block.body,
      line,
      group: readGroup(owner),
      details: { ...owner.details, ...own.details },
      parameter: (id) => {
        for (const part of scope) {
          const definition = parameters.get(part)?.get(id)
          if (definition) return definition
        }
      },
      byType: usesIndicators
        ? readBindings(
            own.tables.length || own === owner ? own.tables : owner.tables,
            warnings
          )
        : undefined
    }
  })
  return { title, metadata, groups, queries, links, warnings }
}

/** Placeholders that only make sense in a query on a list of indicators. */
export const INDICATOR_PLACEHOLDER = /\{\{\s*(?:iocs?|field|table|op)\s*[|}]/

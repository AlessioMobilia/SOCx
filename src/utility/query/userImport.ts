import {
  buildPack,
  importPackIntoLibrary,
  suggestTemplateId,
  type UserQueryTemplate
} from "./builder"
import {
  MAX_QUERY_CHARS,
  parameterizeReadableQuery,
  parseReadablePack,
  readableFilenameKind
} from "./readablePacks"
import { bundledDialectMap } from "./render"

export type PersonalQueryInput = {
  name: string
  description?: string
  dialect: string
  body: string
}

export type PersonalQueryRequest =
  | { action: "add"; query: PersonalQueryInput }
  | { action: "import"; filename: string; text: string; dialect?: string }

export type PersonalQueryResponse = {
  imported: number
  errors: string[]
  warnings: string[]
}

export type UserPackImportResult = PersonalQueryResponse & {
  templates: UserQueryTemplate[]
}

const knownDialects = new Set(bundledDialectMap().keys())

const failed = (
  templates: UserQueryTemplate[],
  error: string
): UserPackImportResult => ({
  templates,
  imported: 0,
  errors: [error],
  warnings: []
})

export const addPersonalQuery = (
  input: PersonalQueryInput,
  current: UserQueryTemplate[]
): UserPackImportResult => {
  const name = input.name.trim()
  const description = input.description?.trim() || undefined
  const { text, variables } = parameterizeReadableQuery(input.body.trim())
  if (!name || !text || !knownDialects.has(input.dialect)) {
    return failed(current, "Enter a name and a query and choose its language.")
  }
  if (
    name.length > 160 ||
    (description?.length ?? 0) > 2_000 ||
    text.length > MAX_QUERY_CHARS
  ) {
    return failed(
      current,
      "The query name, description or text exceeds the length limit."
    )
  }
  const now = new Date().toISOString()
  const entry: UserQueryTemplate = {
    id: suggestTemplateId(
      name,
      current.map((query) => query.id)
    ),
    name,
    description,
    dialect: input.dialect,
    kind: "standard",
    body: text,
    variables,
    createdAt: now,
    updatedAt: now
  }
  const result = buildPack(
    [entry],
    "standard",
    { id: "my-query", name: "My query" },
    { knownDialects }
  )
  if (!result.ok) {
    return failed(current, result.errors[0]?.message ?? "Invalid query.")
  }
  return {
    templates: [...current, entry],
    imported: 1,
    errors: [],
    warnings: []
  }
}

export const importUserPackText = (
  text: string,
  current: UserQueryTemplate[]
): UserPackImportResult => {
  try {
    const result = importPackIntoLibrary(JSON.parse(text), current, {
      knownDialects
    })
    return {
      templates: result.errors.length
        ? current
        : [...current, ...result.templates],
      imported: result.templates.length,
      errors: result.errors.map((error) => `${error.path}: ${error.message}`),
      warnings: []
    }
  } catch {
    return failed(current, "The selected file is not valid JSON.")
  }
}

export const importPersonalQueryFile = (
  input: Extract<PersonalQueryRequest, { action: "import" }>,
  current: UserQueryTemplate[]
): UserPackImportResult => {
  if (/\.json$/i.test(input.filename))
    return importUserPackText(input.text, current)
  if (!readableFilenameKind(input.filename, knownDialects)) {
    return failed(
      current,
      "Choose a Markdown, text, query-language, or SOCx JSON file."
    )
  }
  const result = parseReadablePack(input.text, {
    filename: input.filename,
    id: "personal-file",
    knownDialects,
    fallbackDialect: knownDialects.has(input.dialect ?? "")
      ? input.dialect
      : undefined
  })
  if (result.packs.length === 0) {
    return failed(
      current,
      result.warnings[0] ?? "No supported query found in this file."
    )
  }
  const templates = [...current]
  for (const pack of result.packs) {
    const imported = importPackIntoLibrary(pack, templates, { knownDialects })
    templates.push(...imported.templates)
  }
  return {
    templates,
    imported: templates.length - current.length,
    warnings: result.warnings,
    errors: []
  }
}

import { existsSync, readFileSync } from "node:fs"
import { resolve } from "node:path"
import { afterEach, describe, expect, it, vi } from "vitest"

import { validateQueryPack, type BindableIocType } from "./packSchema"
import { parseReadablePack } from "./readablePacks"
import { fetchSource } from "./registry"
import { bundledDialectMap, renderTemplate } from "./render"

// Optional release audit. Point this at a checkout of socx-query-packs to run
// every published template through the extension's own parser and renderer.
const CATALOG_ROOT = process.env.SOCX_QUERY_PACK_AUDIT_DIR

const SAMPLE_BY_TYPE: Record<BindableIocType, string> = {
  IP: "203.0.113.10",
  Domain: "example.test",
  URL: "https://example.test/CaseSensitivePath",
  Email: "analyst@example.test",
  ASN: "AS64496",
  MAC: "00:11:22:33:44:55",
  CVE: "CVE-2021-44228",
  Hash: "b".repeat(64),
  SHA256: "a".repeat(64),
  SHA1: "a".repeat(40),
  MD5: "a".repeat(32)
}

describe.runIf(Boolean(CATALOG_ROOT))("published query catalogue", () => {
  afterEach(() => vi.unstubAllGlobals())

  it("loads, validates and renders every query like a source", async () => {
    const root = resolve(CATALOG_ROOT!)
    vi.stubGlobal("fetch", async (url: string) => {
      const file = resolve(
        root,
        `.${decodeURIComponent(new URL(url).pathname)}`
      )
      return existsSync(file)
        ? new Response(readFileSync(file, "utf8"))
        : new Response("", { status: 404 })
    })
    const { status, message, packs } = await fetchSource({
      id: "audit",
      url: "https://catalogue.example/index.json",
      enabled: true
    })
    // The message also carries the import warnings of Markdown files.
    expect(message).toBeUndefined()
    expect(status).toBe("ok")

    const dialects = bundledDialectMap()
    for (const pack of packs!) {
      const validated = validateQueryPack(pack, {
        knownDialects: new Set(dialects.keys())
      })
      expect(validated.errors, pack.name).toEqual([])
      expect(validated.warnings, pack.name).toEqual([])

      for (const template of pack.templates) {
        const label = `${pack.name}/${template.id}`
        const indicators = Object.keys(template.byType ?? {}).map((type) => ({
          type: type as BindableIocType,
          value: SAMPLE_BY_TYPE[type as BindableIocType]
        }))
        const outcome = renderTemplate({
          template,
          pack,
          dialects,
          indicators
        })
        expect(outcome.errors, label).toHaveLength(0)
        expect(outcome.queries.length, label).toBeGreaterThan(0)
        for (const query of outcome.queries) {
          expect(query.text.trim(), label).not.toBe("")
          expect(query.text, label).not.toMatch(/\{\{[^}]+\}\}/)
          expect(query.text, label).not.toContain("undefined")
        }
      }
    }
  })

  it("reads the Markdown sources like the published packs", (context) => {
    const root = resolve(CATALOG_ROOT!)
    // Only a catalogue that generates its JSON packs keeps both formats.
    if (!existsSync(resolve(root, "queries"))) context.skip()
    const dialects = bundledDialectMap()
    const plain = (value?: string) => value?.replace(/`([^`]+)`/g, "$1")
    const index = JSON.parse(readFileSync(resolve(root, "index.json"), "utf8"))
    let compared = 0
    for (const { path } of index.packs) {
      const source = path
        .replace("packs/standard/", "queries/hunting/")
        .replace("packs/", "queries/")
        .replace(/json$/, "md")
      if (!existsSync(resolve(root, source))) continue
      const published = validateQueryPack(
        JSON.parse(readFileSync(resolve(root, path), "utf8"))
      ).value!
      const read = parseReadablePack(
        readFileSync(resolve(root, source), "utf8"),
        {
          filename: "source.md",
          id: "audit",
          knownDialects: new Set(dialects.keys())
        }
      )
      expect(read.warnings, source).toEqual([])
      const templates = read.packs.flatMap((pack) =>
        pack.templates.map((template) => ({ pack, template }))
      )
      expect(templates, source).toHaveLength(published.templates.length)
      for (const expected of published.templates) {
        const label = `${source} ${expected.id}`
        const { pack, template } = templates.find(
          (entry) => entry.template.id === expected.id
        )!
        expect(pack.kind, label).toBe(published.kind)
        expect(template, label).toMatchObject(
          JSON.parse(
            JSON.stringify({
              name: plain(expected.name),
              description: plain(expected.description),
              group: expected.group,
              tags: expected.tags,
              mitre: expected.mitre,
              reference: expected.reference,
              maxItems: expected.maxItems,
              excludePrivate: expected.excludePrivate,
              open: expected.open,
              byType: expected.byType
            })
          )
        )
        const indicators = Object.keys(expected.byType ?? {}).map((type) => ({
          type: type as BindableIocType,
          value: SAMPLE_BY_TYPE[type as BindableIocType]
        }))
        const texts = (
          ownPack: Parameters<typeof renderTemplate>[0]["pack"],
          own: Parameters<typeof renderTemplate>[0]["template"]
        ) =>
          renderTemplate({
            template: own,
            pack: ownPack,
            dialects,
            indicators
          }).queries.map(({ text }) => text)
        expect(texts(pack, template), label).toEqual(texts(published, expected))
        compared += 1
      }
    }
    expect(compared).toBeGreaterThan(0)
  })
})

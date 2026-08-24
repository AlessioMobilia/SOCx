import { describe, expect, it } from "vitest"

import { acceptsPackUpdatesAutomatically } from "./packSources"

describe("query pack update preferences", () => {
  it("accepts updates automatically by default for new and existing sources", () => {
    expect(acceptsPackUpdatesAutomatically({})).toBe(true)
    expect(acceptsPackUpdatesAutomatically({ autoAcceptUpdates: true })).toBe(
      true
    )
  })

  it("holds updates for review only when explicitly disabled", () => {
    expect(acceptsPackUpdatesAutomatically({ autoAcceptUpdates: false })).toBe(
      false
    )
  })
})

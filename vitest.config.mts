import { defineConfig } from "vitest/config"

export default defineConfig({
  // Plasmo preserves JSX for Parcel; component tests need it transformed here.
  oxc: { jsx: { runtime: "automatic" } },
  test: { environment: "happy-dom" }
})

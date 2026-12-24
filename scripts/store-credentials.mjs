import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"

// One GitHub secret per value, so that a single key can be replaced on its own.
// The fields match configs/bpp.keys.example.json.
export const STORE_SECRETS = {
  chrome: {
    extId: "CHROME_EXTENSION_ID",
    publisherId: "CHROME_PUBLISHER_ID",
    clientId: "CHROME_CLIENT_ID",
    clientSecret: "CHROME_CLIENT_SECRET",
    refreshToken: "CHROME_REFRESH_TOKEN"
  },
  firefox: {
    apiKey: "FIREFOX_API_KEY",
    apiSecret: "FIREFOX_API_SECRET"
  },
  edge: {
    productId: "EDGE_PRODUCT_ID",
    clientId: "EDGE_CLIENT_ID",
    apiKey: "EDGE_API_KEY"
  }
}

const KEYS_FILE = "configs/bpp.keys.json"

const readKeysFile = (path) => JSON.parse(readFileSync(path, "utf8"))

const isFilled = (value) =>
  typeof value === "string" && value.trim() !== "" && value !== "REPLACE_ME"

/**
 * Credentials of one store, from its environment variables. STORE_KEYS_FILE
 * reads them from a local file instead, to publish without GitHub Actions.
 */
export const readStoreCredentials = (store, env = process.env) => {
  const names = STORE_SECRETS[store]
  const fromFile = env.STORE_KEYS_FILE
    ? readKeysFile(env.STORE_KEYS_FILE)[store]
    : undefined
  const credentials = {}
  const missing = []
  for (const [field, name] of Object.entries(names)) {
    const value = env.STORE_KEYS_FILE ? fromFile?.[field] : env[name]
    if (isFilled(value)) credentials[field] = value.trim()
    else missing.push(env.STORE_KEYS_FILE ? `${store}.${field}` : name)
  }
  if (missing.length > 0) {
    throw new Error(`Missing store credentials: ${missing.join(", ")}`)
  }
  return credentials
}

/** The secrets selected by "edge", "edge.apiKey" or nothing (all of them). */
export const selectSecrets = (keys, target = "") => {
  const [onlyStore, onlyField] = target.split(".")
  const selected = []
  for (const [store, names] of Object.entries(STORE_SECRETS)) {
    if (onlyStore && store !== onlyStore) continue
    for (const [field, name] of Object.entries(names)) {
      if (onlyField && field !== onlyField) continue
      selected.push({
        path: `${store}.${field}`,
        name,
        value: keys[store]?.[field]
      })
    }
  }
  if (selected.length === 0) throw new Error(`Unknown credential "${target}"`)
  const missing = selected.filter(({ value }) => !isFilled(value))
  if (missing.length > 0) {
    throw new Error(
      `Fill in first: ${missing.map(({ path }) => path).join(", ")}`
    )
  }
  return selected.map(({ name, value }) => ({ name, value: value.trim() }))
}

const upload = (target) => {
  for (const { name, value } of selectSecrets(
    readKeysFile(KEYS_FILE),
    target
  )) {
    // The value goes through stdin: arguments are visible to other processes.
    const result = spawnSync("gh", ["secret", "set", name], {
      input: value,
      stdio: ["pipe", "ignore", "inherit"]
    })
    if (result.status !== 0) {
      throw new Error(`${name} was not updated. Is the GitHub CLI signed in?`)
    }
    console.log(`updated  ${name}`)
  }
}

const isCli =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href

if (isCli) {
  const [command, target] = process.argv.slice(2)
  try {
    if (command !== "upload") {
      throw new Error(
        "Usage: node scripts/store-credentials.mjs upload [store[.field]]"
      )
    }
    upload(target)
  } catch (error) {
    console.error(error.message)
    process.exitCode = 1
  }
}

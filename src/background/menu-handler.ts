import { Storage } from "@plasmohq/storage"

import { servicesConfig } from "../utility/servicesConfig"
import {
  copyToClipboard,
  defang,
  extractIOCs,
  formatAndCopySelection,
  formatCVEs,
  identifyIOC,
  refang,
  saveIOC,
  showNotification,
  uniqueStrings
} from "../utility/utils"
import { runMagicIoc } from "./magic-ioc"
import { SOCX_QUERY_PALETTE_MENU } from "./menus"
import {
  parseQueryMenuId,
  QUERY_MENU_OPEN_ALL,
  QUERY_MENU_PREFIX
} from "./query-menus"
import { openQueryPaletteFromMenu } from "./query-palette-menu"
import { openQueryWorkspace } from "./query-workspace"

const storage = new Storage({ area: "local" })

export async function handleMenuClick(info: any, tab: any) {
  if (info.menuItemId === SOCX_QUERY_PALETTE_MENU) {
    const indicators = info.selectionText
      ? (extractIOCs(info.selectionText) ?? [])
      : []
    await openQueryPaletteFromMenu(tab?.id, indicators, undefined, {
      sendMessage: (tabId, message, callback) =>
        chrome.tabs.sendMessage(tabId, message, callback),
      getLastError: () => chrome.runtime.lastError,
      openWorkspace: openQueryWorkspace
    })
    return
  }

  // Pack-specific query entries also work without a selection, right inside a
  // console search bar.
  if (
    info.menuItemId === QUERY_MENU_OPEN_ALL ||
    String(info.menuItemId).startsWith(QUERY_MENU_PREFIX)
  ) {
    const templateKey = parseQueryMenuId(info.menuItemId)
    const indicators = info.selectionText
      ? (extractIOCs(info.selectionText) ?? [])
      : []

    await openQueryPaletteFromMenu(
      tab?.id,
      indicators,
      templateKey ?? undefined,
      {
        sendMessage: (tabId, message, callback) =>
          chrome.tabs.sendMessage(tabId, message, callback),
        getLastError: () => chrome.runtime.lastError,
        openWorkspace: (values) =>
          openQueryWorkspace(values, templateKey ?? undefined)
      }
    )
    return
  }

  const selection = info.selectionText?.trim()
  if (!selection) {
    showNotification("Error", "No text selected.")
    return
  }

  const iocList = extractIOCs(selection) ?? []

  // These entries work on the selected text itself and need no indicator.
  const textOps: Record<string, () => Promise<unknown>> = {
    copyCVE: () => copyToClipboard(formatCVEs(selection, false)),
    copyCVECSV: () => copyToClipboard(formatCVEs(selection, true)),
    extractText: () => formatAndCopySelection(tab.id, info.frameId)
  }

  if (info.menuItemId in textOps) {
    await textOps[info.menuItemId]()
    return
  }

  if (info.menuItemId === "CyberChef") {
    const base64 = btoa(unescape(encodeURIComponent(selection))).replaceAll(
      "=",
      ""
    )
    chrome.tabs.create({
      url: `https://gchq.github.io/CyberChef/#input=${base64}`
    })
    return
  }

  const ioc = iocList[0]
  const type = ioc ? identifyIOC(ioc) : null
  if (!ioc || !type) {
    showNotification("Error", "Invalid IOC.")
    return
  }

  if (info.menuItemId === "refangIOC" || info.menuItemId === "defangIOC") {
    const convert = info.menuItemId === "refangIOC" ? refang : defang
    await copyToClipboard(iocList.map(convert).join("\n"))
    return
  }

  if (info.menuItemId === "AddToBulkCheck") {
    await storage.set("bulkIOCList", uniqueStrings(iocList))
    // Apri la pagina React (tabs/bulk-check.tsx)
    chrome.tabs.create({ url: chrome.runtime.getURL("tabs/bulk-check.html") })
    return
  }

  // The bulk workspace reports private addresses on their own row; a direct
  // lookup of one has nothing to show on a public service.
  if (type === "Private IP") {
    showNotification("Private", "Private IP, skipping analysis.")
    return
  }

  await saveIOC(type, ioc)

  if (info.menuItemId === "MagicIOC") {
    await runMagicIoc({
      ioc,
      type,
      tabId: tab?.id,
      tabIndex: tab?.index,
      windowId: tab?.windowId
    })
    return
  }

  const [menuType, service] = info.menuItemId.toString().split("_")
  const config = servicesConfig.services[service]

  if (config?.supportedTypes.includes(type)) {
    chrome.tabs.create({ url: config.url(type, ioc) })
  } else {
    showNotification("Error", "Invalid service or type.")
  }
}

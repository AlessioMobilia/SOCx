import type { PlasmoCSConfig } from "plasmo"

import { sendToBackground } from "@plasmohq/messaging"

import { createButton, createMagicButton } from "../utility/buttonFactory"
import { estimateCaretRect } from "../utility/caret"
import {
  writeClipboardText,
  writeIntelClipboardText
} from "../utility/clipboard"
import { SOCX_CONFIRM_MESSAGE } from "../utility/confirmBridge"
import { showConfirmDialog } from "../utility/confirmDialog"
import { buildFloatingSubnetIntelPresentation } from "../utility/floatingSubnetIntel"
import {
  IPAPI_API_KEY,
  IPAPI_ENABLED_KEY,
  IPINFO_API_KEY,
  IPINFO_ENABLED_KEY,
  resolveIpinfoPreference,
  resolveKeyedIpapiPreference
} from "../utility/ipEnrichment"
import { rememberEditableTarget } from "../utility/query/insertText"
import {
  OPEN_QUERY_PALETTE_MESSAGE,
  type OpenPaletteMessage
} from "../utility/query/paletteBridge"
import { openQueryPalette } from "../utility/query/paletteController"
import { servicesConfig } from "../utility/servicesConfig"
import {
  captureSmartSelection,
  formatSmartInputSelection,
  type SmartSelectionSnapshot
} from "../utility/smartFormatting"
import { copySmartFormattedText } from "../utility/smartFormattingClipboard"
import { createTooltip } from "../utility/tooltipFactory"
import {
  collectIpIntelSignals,
  extractIOCs,
  formatIOCClipboardEntry,
  formatSelectedText,
  identifyIOC,
  parseAndFormatResults,
  saveIOC,
  showNotification
} from "../utility/utils"

import "tippy.js/dist/tippy.css"

import { Storage } from "@plasmohq/storage"

import {
  resolveSelectionButtonsPreference,
  SELECTION_BUTTONS_KEY,
  SELECTION_BUTTONS_MESSAGE
} from "../utility/buttonPreferences"

console.log("[Plasmo] Content script loaded")
const storage = new Storage({ area: "local" })

export const config: PlasmoCSConfig = {
  matches: ["<all_urls>"],
  all_frames: true
}

const MAX_SELECTION_LENGTH = 256
const MAX_UNIQUE_WORDS = 2
const BUTTON_OFFSET = 6
const BUTTON_MARGIN = 8
const MAGIC_BUTTON_GAP = 10
const HIDDEN_CHAR_REGEX =
  /[\p{Cf}\p{Cc}\u00A0\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180D\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFC]/gu
const NON_ASCII_REGEX = /[^\x20-\x7E]/g
const availableServices = servicesConfig.availableServices as Record<
  string,
  string[]
>

// inizializzazione sicura
if (!(window as any)._formatScriptInitialized) {
  ;(window as any)._formatScriptInitialized = true
  // Controlla se siamo nell'iframe o nella finestra principale
  const isInIframe = window.self !== window.top

  let buttonGroup: HTMLDivElement | null = null
  let lastSelectionSignature: string | null = null
  let lastValidSelection: Selection | null = null
  let lastValidSelectionSnapshot: SmartSelectionSnapshot | null = null
  let lastSnapshotBoundary: {
    startContainer: Node
    startOffset: number
    endContainer: Node
    endOffset: number
  } | null = null
  let repositionScheduled = false
  let lastInteractionRect: DOMRect | null = null
  let lastPointerRect: DOMRect | null = null
  const BUTTON_INTERACTION_SUSPEND_MS = 350
  let lastButtonInteractionAt = 0
  let floatingButtonsEnabled = true

  const now = () =>
    typeof performance !== "undefined" && performance.now
      ? performance.now()
      : Date.now()

  const markButtonInteraction = () => {
    lastButtonInteractionAt = now()
  }

  const shouldSkipDueToButtonInteraction = () =>
    now() - lastButtonInteractionAt < BUTTON_INTERACTION_SUSPEND_MS

  const rememberDomSelection = (selection: Selection) => {
    lastValidSelection = selection
    if (selection.rangeCount === 0) return
    const range = selection.getRangeAt(0)
    const unchanged =
      lastSnapshotBoundary?.startContainer === range.startContainer &&
      lastSnapshotBoundary.startOffset === range.startOffset &&
      lastSnapshotBoundary.endContainer === range.endContainer &&
      lastSnapshotBoundary.endOffset === range.endOffset
    if (unchanged && lastValidSelectionSnapshot) return

    lastValidSelectionSnapshot = captureSmartSelection(selection)
    lastSnapshotBoundary = {
      startContainer: range.startContainer,
      startOffset: range.startOffset,
      endContainer: range.endContainer,
      endOffset: range.endOffset
    }
  }

  const forgetDomSelection = () => {
    lastValidSelection = null
    lastValidSelectionSnapshot = null
    lastSnapshotBoundary = null
  }

  const debouncedMouseSelection = debounce(
    (event?: MouseEvent) => handleSelection(event),
    180
  )
  const deferredSelectionEvaluation = debounce(() => handleSelection(), 120)

  document.addEventListener("mouseup", (event) =>
    debouncedMouseSelection(event as MouseEvent)
  )
  document.addEventListener(
    "pointerup",
    (event) => debouncedMouseSelection(event as MouseEvent),
    true
  )
  document.addEventListener("selectionchange", handleSelectionChange)
  // Captured before the browser menu opens: after the click the focus may have
  // moved, and this is the field a query has to be inserted into.
  document.addEventListener(
    "contextmenu",
    (event) => rememberEditableTarget(event.target),
    true
  )

  const destroyButtonGroup = () => {
    buttonGroup?.remove()
    buttonGroup = null
  }

  const clearSelectionUI = () => {
    if (!buttonGroup && !lastSelectionSignature) {
      return
    }

    destroyButtonGroup()
    lastSelectionSignature = null
    lastInteractionRect = null
    lastPointerRect = null
  }

  const refreshFloatingButtonsPreference = async () => {
    try {
      const storedValue = await storage.get<boolean>(SELECTION_BUTTONS_KEY)
      floatingButtonsEnabled = resolveSelectionButtonsPreference(storedValue)
    } catch {
      floatingButtonsEnabled = true
    }
    if (!floatingButtonsEnabled) {
      clearSelectionUI()
    }
  }

  refreshFloatingButtonsPreference()

  if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== "local") {
        return
      }
      const change = changes[SELECTION_BUTTONS_KEY]
      if (typeof change?.newValue === "boolean") {
        floatingButtonsEnabled = change.newValue
        console.log(
          "[SOCx] Updated floatingButtonsEnabled to:",
          floatingButtonsEnabled
        )
      }
      if (!floatingButtonsEnabled) {
        clearSelectionUI()
      }
    })
  }

  function handleSelectionChange(event?: Event) {
    if (shouldSkipDueToButtonInteraction()) {
      return
    }
    const selection = getActiveSelection(event)
    const hasDomSelection = hasUsableSelection(selection)
    const hasInputSelection = Boolean(getInputSelection(getDeepActiveElement()))
    if (!hasDomSelection && !hasInputSelection) {
      forgetDomSelection()
      clearSelectionUI()
      return
    }
    if (hasDomSelection) {
      rememberDomSelection(selection!)
    }
    deferredSelectionEvaluation()
  }

  const clampValue = (value: number, min: number, max: number) =>
    Math.min(Math.max(value, min), max)

  const clampToViewport = (
    coords: { left: number; top: number },
    width: number,
    height: number
  ) => {
    const docEl = document.documentElement
    const maxLeft = Math.max(
      BUTTON_MARGIN,
      docEl.clientWidth - width - BUTTON_MARGIN
    )
    const maxTop = Math.max(
      BUTTON_MARGIN,
      docEl.clientHeight - height - BUTTON_MARGIN
    )
    return {
      left: clampValue(coords.left, BUTTON_MARGIN, maxLeft),
      top: clampValue(coords.top, BUTTON_MARGIN, maxTop)
    }
  }

  const getDeepActiveElement = (): Element | null => {
    let active: Element | null = document.activeElement
    while (active instanceof HTMLElement && active.shadowRoot?.activeElement) {
      active = active.shadowRoot.activeElement
    }
    return active
  }

  type InputSelectionContext = {
    element: HTMLInputElement | HTMLTextAreaElement
    start: number
    end: number
    text: string
  }

  const getInputSelection = (
    element: Element | null
  ): InputSelectionContext | null => {
    if (element instanceof HTMLTextAreaElement) {
      const { selectionStart, selectionEnd, value } = element
      if (
        selectionStart === null ||
        selectionEnd === null ||
        selectionStart === selectionEnd
      ) {
        return null
      }
      const text = value.slice(selectionStart, selectionEnd)
      return text
        ? {
            element,
            start: selectionStart,
            end: selectionEnd,
            text
          }
        : null
    }

    if (element instanceof HTMLInputElement && element.type !== "password") {
      const { selectionStart, selectionEnd, value } = element
      if (
        selectionStart === null ||
        selectionEnd === null ||
        selectionStart === selectionEnd
      ) {
        return null
      }
      const text = value.slice(selectionStart, selectionEnd)
      return text
        ? {
            element,
            start: selectionStart,
            end: selectionEnd,
            text
          }
        : null
    }

    return null
  }

  const hasUsableSelection = (
    selection: Selection | null
  ): selection is Selection =>
    Boolean(selection && selection.rangeCount > 0 && !selection.isCollapsed)

  const getSelectionFromRootNode = (root: Node | null): Selection | null => {
    if (!root) {
      return null
    }
    if (root instanceof Document) {
      return root.getSelection()
    }
    if (root instanceof ShadowRoot) {
      const getSelectionFn = (
        root as ShadowRoot & {
          getSelection?: () => Selection | null
        }
      ).getSelection
      return typeof getSelectionFn === "function"
        ? getSelectionFn.call(root)
        : null
    }
    return null
  }

  const getSelectionFromEventPath = (event?: Event): Selection | null => {
    if (typeof event?.composedPath !== "function") {
      return null
    }
    for (const entry of event.composedPath()) {
      if (entry instanceof Node) {
        const rootNode = entry.getRootNode?.() ?? null
        const selection = getSelectionFromRootNode(rootNode)
        if (hasUsableSelection(selection)) {
          return selection
        }
      }
    }
    return null
  }

  const getSelectionFromActiveNode = (): Selection | null => {
    const active = getDeepActiveElement()
    if (!active) {
      return null
    }
    return getSelectionFromRootNode(active.getRootNode?.() ?? null)
  }

  const getActiveSelection = (event?: Event): Selection | null => {
    const docSelection = window.getSelection()
    if (hasUsableSelection(docSelection)) {
      return docSelection
    }
    const eventSelection = getSelectionFromEventPath(event)
    if (hasUsableSelection(eventSelection)) {
      return eventSelection
    }
    const activeSelection = getSelectionFromActiveNode()
    if (hasUsableSelection(activeSelection)) {
      return activeSelection
    }
    return docSelection
  }

  const isEventFromButtonUI = (event?: Event | null): boolean => {
    if (!event || !buttonGroup) {
      return false
    }
    if (typeof event.composedPath === "function") {
      return event
        .composedPath()
        .some(
          (node) =>
            node === buttonGroup ||
            (node instanceof Node && buttonGroup.contains(node))
        )
    }
    const target = event.target
    return target instanceof Node ? buttonGroup.contains(target) : false
  }

  const getEventPointerRect = (
    event?: MouseEvent | PointerEvent | null
  ): DOMRect | null => {
    if (
      !event ||
      typeof event.clientX !== "number" ||
      typeof event.clientY !== "number"
    ) {
      return null
    }
    return new DOMRect(event.clientX, event.clientY, 1, 1)
  }

  const getEventTargetRect = (event?: Event): DOMRect | null => {
    if (!event) {
      return null
    }
    const target = event.target
    if (target instanceof Element) {
      return target.getBoundingClientRect()
    }
    return null
  }

  const prepareFloatingButton = (button: HTMLButtonElement) => {
    button.style.position = "static"
    button.style.margin = "0"
    button.style.flex = "0 0 auto"
  }

  const mountButtonGroup = (buttons: HTMLButtonElement[]) => {
    destroyButtonGroup()
    if (!buttons.length) return

    const container = document.createElement("div")
    container.id = "socx-floating-actions"
    container.style.position = "fixed"
    container.style.display = "flex"
    container.style.alignItems = "center"
    container.style.gap = `${MAGIC_BUTTON_GAP}px`
    container.style.zIndex = "2147483647"
    container.style.visibility = "hidden"
    container.style.pointerEvents = "auto"

    buttons.forEach((button) => {
      prepareFloatingButton(button)
      container.appendChild(button)
    })

    const registerInteraction = () => markButtonInteraction()
    container.addEventListener("pointerdown", registerInteraction, true)
    container.addEventListener("pointerup", registerInteraction, true)
    container.addEventListener("click", registerInteraction, true)
    container.addEventListener("contextmenu", registerInteraction, true)

    document.body.appendChild(container)
    buttonGroup = container
  }

  function positionButtonGroup(geometry: SelectionGeometry | null) {
    if (!buttonGroup || !geometry) {
      return
    }

    const anchorRect = geometry.caret ?? geometry.bounds
    const selectionRect = geometry.bounds ?? geometry.caret
    if (!anchorRect || !selectionRect) {
      return
    }

    const groupWidth =
      buttonGroup.offsetWidth || buttonGroup.getBoundingClientRect().width || 28
    const groupHeight =
      buttonGroup.offsetHeight ||
      buttonGroup.getBoundingClientRect().height ||
      28

    const verticalCenter =
      anchorRect.top + (anchorRect.height - groupHeight) / 2
    const horizontalCenter =
      anchorRect.left + (anchorRect.width - groupWidth) / 2

    const candidates = [
      { left: selectionRect.right + BUTTON_OFFSET, top: verticalCenter },
      {
        left: selectionRect.left - BUTTON_OFFSET - groupWidth,
        top: verticalCenter
      },
      { left: horizontalCenter, top: selectionRect.bottom + BUTTON_OFFSET },
      {
        left: horizontalCenter,
        top: selectionRect.top - BUTTON_OFFSET - groupHeight
      }
    ]

    let bestPlacement = clampToViewport(candidates[0], groupWidth, groupHeight)
    let smallestAdjustment = Number.POSITIVE_INFINITY

    for (const candidate of candidates) {
      const clamped = clampToViewport(candidate, groupWidth, groupHeight)
      const adjustment =
        Math.abs(clamped.left - candidate.left) +
        Math.abs(clamped.top - candidate.top)
      if (adjustment < smallestAdjustment) {
        smallestAdjustment = adjustment
        bestPlacement = clamped
        if (adjustment === 0) {
          break
        }
      }
    }

    buttonGroup.style.left = `${bestPlacement.left}px`
    buttonGroup.style.top = `${bestPlacement.top}px`
    buttonGroup.style.visibility = "visible"
  }

  type SelectionGeometry = {
    caret: DOMRect | null
    bounds: DOMRect | null
  }

  const buildSelectionSignature = (
    text: string,
    geometry: SelectionGeometry | null
  ): string => {
    const rect = geometry?.bounds ?? geometry?.caret
    if (!rect) return `${text}-no-rect-${window.location.href}`
    return `${text}-${Math.round(rect.top)}-${Math.round(rect.left)}-${window.location.href}`
  }

  const getFocusRect = (selection: Selection): DOMRect | null => {
    const focusNode = selection.focusNode
    if (!focusNode) {
      return null
    }

    try {
      const focusRange = document.createRange()
      focusRange.setStart(focusNode, selection.focusOffset)
      focusRange.collapse(true)
      const focusRects = focusRange.getClientRects()
      if (focusRects.length > 0) {
        return focusRects[focusRects.length - 1]
      }
      const collapsedRect = focusRange.getBoundingClientRect()
      if (collapsedRect.width || collapsedRect.height) {
        return collapsedRect
      }
    } catch (err) {
      console.warn("Unable to compute focus rect:", err)
    }

    return null
  }

  const mergeRectList = (rects: DOMRectList | DOMRect[]): DOMRect | null => {
    let minLeft = Number.POSITIVE_INFINITY
    let minTop = Number.POSITIVE_INFINITY
    let maxRight = Number.NEGATIVE_INFINITY
    let maxBottom = Number.NEGATIVE_INFINITY
    let found = false

    const visit = (rect: DOMRect) => {
      if (rect.width || rect.height) {
        found = true
        if (rect.left < minLeft) minLeft = rect.left
        if (rect.top < minTop) minTop = rect.top
        if (rect.right > maxRight) maxRight = rect.right
        if (rect.bottom > maxBottom) maxBottom = rect.bottom
      }
    }

    const list = Array.isArray(rects) ? rects : Array.from(rects)
    list.forEach(visit)

    if (!found) {
      return null
    }
    return new DOMRect(
      minLeft,
      minTop,
      Math.max(0, maxRight - minLeft),
      Math.max(0, maxBottom - minTop)
    )
  }

  const getRangeRect = (range: Range): DOMRect | null => {
    const rects = range.getClientRects()
    const merged = mergeRectList(rects)
    if (merged) {
      return merged
    }
    const fallbackRect = range.getBoundingClientRect()
    if (fallbackRect.width || fallbackRect.height) {
      return fallbackRect
    }
    return null
  }

  const isUsableRect = (rect: DOMRect | null) =>
    Boolean(
      rect &&
      (rect.width > 0 || rect.height > 0 || rect.top > 0 || rect.left > 0)
    )

  const getSelectionGeometry = (
    selection: Selection | null,
    inputSelection: InputSelectionContext | null,
    fallbackRect?: DOMRect | null
  ): SelectionGeometry | null => {
    let caretRect: DOMRect | null = null
    let boundsRect: DOMRect | null = null

    if (inputSelection) {
      const caretEstimate =
        estimateCaretRect(inputSelection.element) ??
        inputSelection.element.getBoundingClientRect()
      caretRect = caretEstimate
      boundsRect = caretEstimate
      return { caret: caretRect, bounds: boundsRect }
    }

    const activeEl = getDeepActiveElement()
    if (
      activeEl instanceof HTMLInputElement ||
      activeEl instanceof HTMLTextAreaElement
    ) {
      const caretEstimate =
        estimateCaretRect(activeEl) ?? activeEl.getBoundingClientRect()
      caretRect = caretEstimate
      boundsRect = caretEstimate
      return { caret: caretRect, bounds: boundsRect }
    }

    if (activeEl instanceof HTMLElement && activeEl.isContentEditable) {
      caretRect = estimateCaretRect(activeEl)
      boundsRect = caretRect ?? activeEl.getBoundingClientRect()
    }

    if (selection?.rangeCount) {
      if (!caretRect) {
        caretRect = getFocusRect(selection)
      }

      const range = selection.getRangeAt(0)
      const rangeRect = getRangeRect(range)
      if (rangeRect?.width || rangeRect?.height) {
        boundsRect = rangeRect
      }
    }

    const caretUsable = isUsableRect(caretRect)
    const boundsUsable = isUsableRect(boundsRect)

    if (!caretUsable && fallbackRect) {
      caretRect = fallbackRect
    }

    if (!boundsUsable && caretRect) {
      boundsRect = caretRect
    }

    if (!isUsableRect(caretRect) && !isUsableRect(boundsRect)) {
      return null
    }

    if (!caretRect && boundsRect) {
      caretRect = boundsRect
    }
    if (!boundsRect && caretRect) {
      boundsRect = caretRect
    }

    return { caret: caretRect, bounds: boundsRect }
  }

  const stripHiddenChars = (value: string): string =>
    value.replace(HIDDEN_CHAR_REGEX, "")
  const asciiSafe = (value: string): string =>
    stripHiddenChars(value).normalize("NFKC").replace(NON_ASCII_REGEX, "")

  const sanitizeToken = (raw: string): string =>
    asciiSafe(raw).replace(/^\W+|\W+$/g, "")

  const extractTokenFromSelection = (sel: Selection | null): string | null => {
    if (!sel) return null
    const tryNode = (node: Node | null, offset: number): string | null => {
      if (node && node.nodeType === Node.TEXT_NODE) {
        const text = (node as Text).data || ""
        const idx = clampValue(offset, 0, text.length)
        let start = idx
        let end = idx
        const isAllowed = (ch: string) => /[A-Za-z0-9_:\.\-\/\%]/.test(ch)
        while (start > 0 && isAllowed(text[start - 1])) start--
        while (end < text.length && isAllowed(text[end])) end++
        const token = text.slice(start, end)
        return token ? sanitizeToken(token) : null
      }
      return null
    }
    return (
      tryNode(sel.focusNode, sel.focusOffset) ||
      tryNode(sel.anchorNode, sel.anchorOffset) ||
      null
    )
  }

  const extractTokenFromInputSelection = (
    context: InputSelectionContext | null
  ): string | null => {
    if (!context) return null
    const value = context.element.value
    const caretIndex = clampValue(context.end, 0, value.length)
    let start = caretIndex
    let end = caretIndex
    const isAllowed = (ch: string) => /[A-Za-z0-9_:\.\-\/\%]/.test(ch)
    while (start > 0 && isAllowed(value[start - 1])) start--
    while (end < value.length && isAllowed(value[end])) end++
    const token = value.slice(start, end)
    return token ? sanitizeToken(token) : null
  }

  async function handleSelection(event?: MouseEvent) {
    if (isEventFromButtonUI(event) || shouldSkipDueToButtonInteraction()) {
      return
    }
    if (!floatingButtonsEnabled) {
      clearSelectionUI()
      return
    }

    const rawSelection = getActiveSelection(event)
    const selection = hasUsableSelection(rawSelection) ? rawSelection : null
    const activeElement = getDeepActiveElement()
    const inputSelection = getInputSelection(activeElement)
    const pointerRect = getEventPointerRect(event)
    if (pointerRect) {
      lastPointerRect = pointerRect
    }
    const targetRect = getEventTargetRect(event)
    const fallbackRect =
      pointerRect ?? targetRect ?? lastPointerRect ?? lastInteractionRect

    // Firefox reports an empty page selection while text is selected inside a
    // field, so an empty string has to fall through as well.
    const rawText = rawSelection?.toString() || inputSelection?.text || ""
    const selectedText = asciiSafe(rawText).trim()
    if (!selectedText) {
      forgetDomSelection()
      clearSelectionUI()
      return
    }

    if (selection) rememberDomSelection(selection)

    if (selectedText.length > MAX_SELECTION_LENGTH) {
      clearSelectionUI()
      return
    }

    // No longer hard-fail on multiple words; we will try to pick IOC at caret

    let ioc: string | null = null
    let type: string | null = null
    // 1) Exact selection is a valid IOC
    const directType = identifyIOC(selectedText)
    if (directType) {
      ioc = directType === "CVE" ? selectedText.toUpperCase() : selectedText
      type = directType
    } else {
      // 2) Try token at caret
      const token =
        extractTokenFromSelection(selection) ||
        extractTokenFromInputSelection(inputSelection)
      if (token) {
        const tokType = identifyIOC(token)
        if (tokType) {
          ioc = token
          type = tokType
        }
      }
    }

    // 3) Fallback to first IOC found in selection
    if (!ioc) {
      const iocs = extractIOCs(selectedText)
      if (iocs && iocs.length > 0) {
        ioc = iocs[0]
        type = identifyIOC(ioc)
      }
    }

    if (!ioc || !type) {
      clearSelectionUI()
      return
    }

    const selectionMatchesIOC = selectedText === ioc
    const selectionIncludesWhitespace = /\s/.test(selectedText)
    const selectionLongerThanIOC = selectedText.length > ioc.length
    if (
      !selectionMatchesIOC &&
      selectionLongerThanIOC &&
      (selectionIncludesWhitespace || selectedText.length - ioc.length > 3)
    ) {
      clearSelectionUI()
      return
    }

    const vtSupported = ["IP", "Domain", "URL", "Hash"]
    const abuseSupported = ["IP", "Subnet"]
    const nvdSupported = ["CVE"]
    const isSupported =
      vtSupported.includes(type) ||
      abuseSupported.includes(type) ||
      nvdSupported.includes(type)
    const hasConfiguredServices = Boolean(availableServices[type]?.length)
    if (!isSupported && !hasConfiguredServices) {
      clearSelectionUI()
      return
    }

    let geometry: SelectionGeometry | null = null
    try {
      geometry = getSelectionGeometry(selection, inputSelection, fallbackRect)
    } catch (err) {
      console.warn("Unable to derive selection rect:", err)
      geometry = null
    }

    if (!geometry) {
      clearSelectionUI()
      return
    }

    const resolvedAnchor = geometry.caret ?? geometry.bounds ?? fallbackRect
    if (resolvedAnchor) {
      lastInteractionRect = resolvedAnchor
    }

    const selectionSignature = buildSelectionSignature(selectedText, geometry)
    if (selectionSignature === lastSelectionSignature && buttonGroup) {
      positionButtonGroup(geometry)
      return
    }
    lastSelectionSignature = selectionSignature

    destroyButtonGroup()

    const button = isSupported
      ? createButton(ioc, async () => {
          try {
            const response = await getIOCInfo(ioc)
            const data = response.results?.[Object.keys(response.results)[0]]
            const ipSignals = collectIpIntelSignals(
              data?.Ipapi,
              data?.ProxyCheck,
              data?.IPinfo
            )
            const fallbackInfo = "⚠️ No intelligence data available"
            const subnetPresentation =
              type === "Subnet"
                ? buildFloatingSubnetIntelPresentation(ioc, data)
                : null
            const baseInfo =
              subnetPresentation?.report ||
              parseAndFormatResults(data) ||
              fallbackInfo
            const clipboardInfo =
              subnetPresentation?.clipboard ||
              formatIOCClipboardEntry(ioc, data) ||
              baseInfo

            await createTooltip(
              baseInfo,
              button,
              ipSignals,
              type,
              subnetPresentation?.abuseError
            )
            await writeIntelClipboardText(clipboardInfo)
            if (!(await saveIOC(type, ioc))) {
              showNotification("Error", "Failed to save the IOC")
            }
          } catch (err) {
            console.error("Fetch error:", err)
            const subnetPresentation =
              type === "Subnet"
                ? buildFloatingSubnetIntelPresentation(ioc, {
                    AbuseIPDB: {
                      error: "Unable to retrieve AbuseIPDB intelligence."
                    }
                  })
                : null
            await createTooltip(
              subnetPresentation?.report ||
                "❌ Error retrieving IOC information.",
              button,
              [],
              type,
              subnetPresentation?.abuseError
            )
            if (subnetPresentation?.clipboard) {
              await writeIntelClipboardText(subnetPresentation.clipboard)
            }
          }
        })
      : null

    const buttonsToShow: HTMLButtonElement[] = []
    if (button) {
      buttonsToShow.push(button)
    }

    const magicButton = hasConfiguredServices
      ? createMagicButton(ioc, () => requestIOCInfo(ioc))
      : null
    if (magicButton) {
      buttonsToShow.push(magicButton)
    }

    if (!buttonsToShow.length) {
      clearSelectionUI()
      return
    }

    mountButtonGroup(buttonsToShow)
    positionButtonGroup(geometry)
  }

  const scheduleReposition = () => {
    if (repositionScheduled || !buttonGroup) return
    repositionScheduled = true

    const run = () => {
      repositionScheduled = false
      repositionButtons()
    }

    if (typeof window.requestAnimationFrame === "function") {
      window.requestAnimationFrame(run)
    } else {
      window.setTimeout(run, 16)
    }
  }

  // Update button positions on any scroll (including nested containers) and resize
  window.addEventListener("scroll", scheduleReposition, { passive: true })
  document.addEventListener("scroll", scheduleReposition, {
    passive: true,
    capture: true
  })
  window.addEventListener("resize", scheduleReposition)

  function repositionButtons() {
    if (!buttonGroup || shouldSkipDueToButtonInteraction()) return
    let selection = getActiveSelection()
    if (!hasUsableSelection(selection)) {
      selection = hasUsableSelection(lastValidSelection)
        ? lastValidSelection
        : null
    }
    const activeElement = getDeepActiveElement()
    const inputSelection = getInputSelection(activeElement)
    let geometry: SelectionGeometry | null = null
    try {
      geometry = getSelectionGeometry(
        selection,
        inputSelection,
        lastInteractionRect ?? lastPointerRect
      )
    } catch (err) {
      geometry = null
    }
    if (!geometry) return

    const anchorRect = geometry.caret ?? geometry.bounds
    if (anchorRect) {
      lastInteractionRect = anchorRect
    }
    positionButtonGroup(geometry)
  }

  // Observe DOM changes to adjust button positions
  const observer = new MutationObserver((records) => {
    // Moving the buttons is itself a mutation: reacting to it would reposition
    // them on every frame for as long as they are visible.
    if (records.some(({ target }) => !buttonGroup?.contains(target))) {
      scheduleReposition()
    }
  })
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    characterData: true
  })

  scheduleReposition()

  const getEnrichmentPrefs = async () => {
    try {
      const prefs = await storage.getMany([
        IPAPI_API_KEY,
        IPAPI_ENABLED_KEY,
        IPINFO_ENABLED_KEY,
        IPINFO_API_KEY,
        "proxyCheckEnabled"
      ])
      const ipapiSetting = prefs[IPAPI_ENABLED_KEY]
      const ipapiApiKey = prefs[IPAPI_API_KEY]
      const ipinfoSetting = prefs[IPINFO_ENABLED_KEY]
      const ipinfoApiKey = prefs[IPINFO_API_KEY]
      const proxySetting = prefs.proxyCheckEnabled
      return {
        ipapi: resolveKeyedIpapiPreference(
          ipapiSetting,
          Boolean(String(ipapiApiKey ?? "").trim())
        ),
        ipinfo: resolveIpinfoPreference(
          ipinfoSetting,
          Boolean(String(ipinfoApiKey ?? "").trim())
        ),
        proxy: Boolean(proxySetting)
      }
    } catch {
      return { ipapi: false, ipinfo: false, proxy: false }
    }
  }

  function getIOCInfo(ioc: string): Promise<any> {
    const type = identifyIOC(ioc)
    const selectedServices = [
      type === "IP" || type === "Subnet"
        ? "AbuseIPDB"
        : type === "CVE"
          ? "NVD"
          : "VirusTotal"
    ]
    console.log("Selected services:", selectedServices)
    return getEnrichmentPrefs().then((prefs) =>
      sendToBackground({
        name: "check-bulk-iocs",
        body: {
          iocList: [ioc],
          services: selectedServices,
          includeIpapi: prefs.ipapi,
          includeIpinfo: prefs.ipinfo,
          includeProxyCheck: prefs.proxy
        }
      })
    )
  }

  function requestIOCInfo(ioc: string): Promise<any> {
    return sendToBackground({
      name: "magic-ioc-request",
      body: {
        IOC: ioc
      }
    })
  }

  function debounce(fn: Function, delay: number) {
    let timeout: ReturnType<typeof setTimeout>
    return (...args: any[]) => {
      clearTimeout(timeout)
      timeout = setTimeout(() => fn(...args), delay)
    }
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.name === "copy-to-clipboard") {
      const text = message.body?.text
      if (typeof text === "string") {
        writeClipboardText(text, { silent: true }).then((result) => {
          sendResponse({
            success: result.success,
            fallback: result.method === "exec-command",
            error:
              result.error instanceof Error
                ? result.error.message
                : result.error
          })
        })

        return true // Keep channel open for async response
      } else {
        sendResponse({ success: false, error: "Invalid text" })
      }
    } else if (message?.name === OPEN_QUERY_PALETTE_MESSAGE) {
      const body = (message as OpenPaletteMessage).body ?? {}
      openQueryPalette({
        indicators: body.indicators,
        kind: body.kind,
        templateKey: body.templateKey
      }).then(
        (opened) => sendResponse({ opened }),
        (error) => {
          console.error("Query palette failed to open:", error)
          sendResponse({ opened: false })
        }
      )

      return true // Keep channel open for async response
    } else if (message?.name === SOCX_CONFIRM_MESSAGE) {
      showConfirmDialog({
        title: message.body?.title ?? "Confirm",
        message: message.body?.message ?? "",
        confirmLabel: message.body?.confirmLabel,
        cancelLabel: message.body?.cancelLabel,
        timeoutMs: message.body?.timeoutMs
      }).then((confirmed) => sendResponse({ confirmed }))

      return true // Keep channel open for async response
    } else if (message?.name === "format-selection") {
      const inputText = formatSmartInputSelection(getDeepActiveElement())
      const formattedText =
        inputText ??
        (lastValidSelection
          ? formatSelectedText(lastValidSelection, lastValidSelectionSnapshot)
          : "")
      if (!formattedText.trim() && message?.silentWhenEmpty) {
        sendResponse({
          success: false,
          formatted: "",
          error: "No selection in this frame"
        })
        return
      }
      copySmartFormattedText(formattedText).then(sendResponse)
      return true
    } else if (message?.type === SELECTION_BUTTONS_MESSAGE) {
      floatingButtonsEnabled = Boolean(message.enabled)
      if (!floatingButtonsEnabled) {
        clearSelectionUI()
      }
    }
  })
}

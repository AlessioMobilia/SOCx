import { beforeEach, describe, expect, it, vi } from "vitest"

import { handleMenuClick } from "./menu-handler"

const mocks = vi.hoisted(() => ({
  copyToClipboard: vi.fn(async () => {}),
  formatAndCopySelection: vi.fn(async () => {}),
  saveIOC: vi.fn(async () => true),
  showNotification: vi.fn(),
  runMagicIoc: vi.fn(async () => {}),
  storageSet: vi.fn(async () => {})
}))

vi.mock("@plasmohq/storage", () => ({
  Storage: class {
    set = mocks.storageSet
  }
}))
vi.mock("./magic-ioc", () => ({ runMagicIoc: mocks.runMagicIoc }))
vi.mock("./query-workspace", () => ({ openQueryWorkspace: vi.fn() }))
vi.mock("../utility/utils", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../utility/utils")>()),
  copyToClipboard: mocks.copyToClipboard,
  formatAndCopySelection: mocks.formatAndCopySelection,
  saveIOC: mocks.saveIOC,
  showNotification: mocks.showNotification
}))

const click = (menuItemId: string, selectionText: string) =>
  handleMenuClick({ menuItemId, selectionText, frameId: 0 }, { id: 7 })

describe("handleMenuClick", () => {
  const create = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
    vi.stubGlobal("chrome", {
      tabs: { create },
      runtime: { getURL: (path: string) => `chrome-extension://id/${path}` }
    })
  })

  it("formats and decodes selections that contain no indicator", async () => {
    await click("extractText", "User: alice")
    expect(mocks.formatAndCopySelection).toHaveBeenCalledWith(7, 0)

    await click("CyberChef", "hello world")
    expect(create).toHaveBeenCalledWith({
      url: "https://gchq.github.io/CyberChef/#input=aGVsbG8gd29ybGQ"
    })
  })

  it("reports a selection without indicators instead of throwing", async () => {
    await click("defangIOC", "nothing here")
    expect(mocks.copyToClipboard).not.toHaveBeenCalled()
    expect(mocks.showNotification).toHaveBeenCalledWith("Error", "Invalid IOC.")
  })

  it("does not look up private addresses", async () => {
    await click("MagicIOC", "10.0.0.1")
    await click("IP_VirusTotal", "127.0.0.1")
    expect(mocks.runMagicIoc).not.toHaveBeenCalled()
    expect(create).not.toHaveBeenCalled()
    expect(mocks.saveIOC).not.toHaveBeenCalled()
  })

  it("sends mixed selections to the bulk check", async () => {
    await click("AddToBulkCheck", "10.0.0.1 and 8.8.8.8")
    expect(mocks.storageSet).toHaveBeenCalledWith("bulkIOCList", [
      "10.0.0.1",
      "8.8.8.8"
    ])
  })

  it("opens the chosen service", async () => {
    await click("IP_VirusTotal", "8.8.8.8")
    expect(create).toHaveBeenCalledWith({
      url: "https://www.virustotal.com/gui/ip-address/8.8.8.8"
    })
  })
})

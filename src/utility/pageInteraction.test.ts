import { afterEach, describe, expect, it, vi } from "vitest"

import { createButton, createMagicButton } from "./buttonFactory"
import { requestTabConfirmation } from "./confirmBridge"
import { showConfirmDialog } from "./confirmDialog"
import { resolveTarget } from "./query/insertText"

const click = (element: Element, trusted: boolean) => {
  const event = new MouseEvent("click", { bubbles: true })
  Object.defineProperty(event, "isTrusted", { value: trusted })
  element.dispatchEvent(event)
}

afterEach(() => {
  document.body.replaceChildren()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe("controls rendered inside the page", () => {
  it("ignores lookups triggered by a click the page made up", () => {
    const onClick = vi.fn()
    for (const button of [
      createButton("8.8.8.8", onClick)!,
      createMagicButton("8.8.8.8", onClick)
    ]) {
      click(button, false)
    }
    expect(onClick).not.toHaveBeenCalled()
    click(createButton("8.8.8.8", onClick)!, true)
    expect(onClick).toHaveBeenCalledOnce()
  })

  it("only accepts a confirmation from a real click", async () => {
    const answer = showConfirmDialog({ title: "Open?", message: "6 tabs" })
    const [, confirm] = document.querySelectorAll("[data-socx-confirm] button")
    click(confirm, false)
    expect(document.querySelector("[data-socx-confirm]")).not.toBeNull()
    click(confirm, true)
    await expect(answer).resolves.toBe(true)
  })

  it("closes the confirmation when the background stops waiting", async () => {
    vi.useFakeTimers()
    const answer = showConfirmDialog({
      title: "Open?",
      message: "6 tabs",
      timeoutMs: 100
    })
    await vi.advanceTimersByTimeAsync(100)
    await expect(answer).resolves.toBe(false)
    expect(document.querySelector("[data-socx-confirm]")).toBeNull()
  })

  it("tells the dialog how long the background will wait", async () => {
    const sendMessage = vi.fn((_tab, _message, reply) =>
      reply({ confirmed: true })
    )
    vi.stubGlobal("chrome", { tabs: { sendMessage }, runtime: {} })
    await expect(
      requestTabConfirmation(1, { title: "T", message: "M" }, 500)
    ).resolves.toBe(true)
    expect(sendMessage.mock.calls[0][1].body.timeoutMs).toBe(500)
  })

  it("never picks a password field as the insertion target", () => {
    document.body.innerHTML = '<input type="password" />'
    document.querySelector("input")!.focus()
    expect(resolveTarget()).toBeNull()
  })
})

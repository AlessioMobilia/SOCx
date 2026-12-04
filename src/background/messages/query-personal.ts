import type { PlasmoMessaging } from "@plasmohq/messaging"

import { updateUserLibrary } from "../../utility/query/registry"
import {
  addPersonalQuery,
  importPersonalQueryFile,
  type PersonalQueryRequest,
  type PersonalQueryResponse
} from "../../utility/query/userImport"

let writes = Promise.resolve()

const handler: PlasmoMessaging.MessageHandler<
  PersonalQueryRequest,
  PersonalQueryResponse
> = async (req, res) => {
  const body = req.body
  if (
    req.sender?.url?.split(/[?#]/, 1)[0] !==
      chrome.runtime.getURL("options.html") ||
    (body?.action !== "add" && body?.action !== "import")
  ) {
    res.send({
      imported: 0,
      errors: ["Open SOCx Options to add a query."],
      warnings: []
    })
    return
  }

  // Serialize writes from all open options pages so imports and saves append.
  const pending = writes.then(() =>
    updateUserLibrary((current) =>
      body.action === "add"
        ? addPersonalQuery(body.query, current)
        : importPersonalQueryFile(body, current)
    )
  )
  writes = pending.then(
    () => undefined,
    () => undefined
  )
  try {
    const { imported, errors, warnings } = await pending
    res.send({ imported, errors, warnings })
  } catch {
    res.send({
      imported: 0,
      errors: ["Unable to save personal queries."],
      warnings: []
    })
  }
}

export default handler

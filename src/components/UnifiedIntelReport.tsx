import { ClipboardDocumentListIcon } from "@heroicons/react/24/outline"
import React, { useMemo } from "react"

import { writeIntelClipboardText } from "../utility/clipboard"
import type { IntelTone } from "../utility/intelFormatting"
import {
  buildUnifiedIntelFacts,
  formatUnifiedIntelReport,
  type UnifiedIntelFact
} from "../utility/unifiedIntel"

const FACT_TONE: Record<IntelTone, string> = {
  danger: "border-rose-500/30 bg-rose-500/10 text-rose-900 dark:text-rose-100",
  warning:
    "border-amber-500/30 bg-amber-500/10 text-amber-900 dark:text-amber-100",
  success:
    "border-emerald-500/30 bg-emerald-500/10 text-emerald-900 dark:text-emerald-100",
  neutral:
    "border-socx-border-light bg-white/70 text-socx-ink dark:border-socx-border-dark dark:bg-socx-panel/60 dark:text-white"
}

const FactGrid = ({ facts }: { facts: UnifiedIntelFact[] }) => (
  <div className="grid gap-2 sm:grid-cols-2">
    {facts.map((fact, index) => (
      <div
        key={`${fact.label}-${fact.value}-${index}`}
        className={`min-w-0 rounded-xl border px-3 py-2 ${FACT_TONE[fact.tone]}`}>
        <p className="text-[9px] font-semibold uppercase tracking-[0.14em] opacity-70">
          {fact.label}
        </p>
        <p className="mt-0.5 break-words text-xs font-medium">{fact.value}</p>
      </div>
    ))}
  </div>
)

export interface UnifiedIntelReportProps {
  data: any
  copyPrefix?: string
  emptyMessage?: string
  initialFieldCount?: number
}

/** Shared result surface used by Bulk Check and IP/Subnet Intelligence. */
const UnifiedIntelReport: React.FC<UnifiedIntelReportProps> = ({
  data,
  copyPrefix = "",
  emptyMessage = "No structured intelligence available yet.",
  initialFieldCount = 8
}) => {
  const facts = useMemo(() => buildUnifiedIntelFacts(data), [data])
  const visible = facts.slice(0, initialFieldCount)
  const additional = facts.slice(initialFieldCount)
  const report = useMemo(() => formatUnifiedIntelReport(data), [data])

  return (
    <div className="rounded-2xl border border-socx-border-light bg-socx-cloud-soft/40 px-4 py-3 dark:border-socx-border-dark dark:bg-socx-panel/50">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
            Unified intelligence report
          </p>
          {facts.length > 0 && (
            <p className="text-[11px] text-socx-muted dark:text-socx-muted-dark">
              {facts.length} deduplicated field{facts.length === 1 ? "" : "s"}
            </p>
          )}
        </div>
        <button
          type="button"
          disabled={!report}
          onClick={() =>
            writeIntelClipboardText(
              [copyPrefix.trim(), report].filter(Boolean).join("\n"),
              { successMessage: "✔️ Unified intelligence copied" }
            )
          }
          className="inline-flex items-center gap-1 rounded-full border border-socx-border-light px-2.5 py-1 text-[11px] font-semibold text-socx-muted transition hover:border-socx-accent hover:text-socx-accent disabled:cursor-not-allowed disabled:opacity-40 dark:border-socx-border-dark">
          <ClipboardDocumentListIcon className="h-3.5 w-3.5" />
          Copy
        </button>
      </div>

      {visible.length > 0 ? (
        <div className="mt-3">
          <FactGrid facts={visible} />
          {additional.length > 0 && (
            <details className="mt-3 rounded-xl border border-dashed border-socx-border-light px-3 py-2 dark:border-socx-border-dark">
              <summary className="cursor-pointer text-xs font-semibold text-socx-muted hover:text-socx-accent dark:text-socx-muted-dark">
                Show {additional.length} additional field
                {additional.length === 1 ? "" : "s"}
              </summary>
              <div className="mt-2">
                <FactGrid facts={additional} />
              </div>
            </details>
          )}
        </div>
      ) : (
        <p className="mt-2 text-xs text-socx-muted dark:text-socx-muted-dark">
          {emptyMessage}
        </p>
      )}
    </div>
  )
}

export default UnifiedIntelReport

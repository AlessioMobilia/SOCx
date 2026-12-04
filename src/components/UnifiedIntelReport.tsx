import { ClipboardDocumentListIcon } from "@heroicons/react/24/outline"
import React, { useMemo } from "react"

import { writeIntelClipboardText } from "../utility/clipboard"
import {
  classifyIntelTextLine,
  type IntelTone
} from "../utility/intelFormatting"
import {
  buildSubnetAttributionFacts,
  buildUnifiedIntelFacts,
  DEFAULT_INITIAL_INTEL_FACT_COUNT,
  excludeUnifiedIntelFactLabels,
  formatUnifiedIntelFacts,
  formatUnifiedIntelReport,
  splitUnifiedIntelFacts,
  type UnifiedIntelFact
} from "../utility/unifiedIntel"

const INTEL_PILL_TONE: Record<IntelTone, string> = {
  danger: "bg-rose-500/20 text-rose-900 dark:text-rose-100",
  warning: "bg-amber-500/20 text-amber-900 dark:text-amber-100",
  success: "bg-emerald-500/20 text-emerald-900 dark:text-emerald-100",
  neutral:
    "bg-socx-cloud-soft text-socx-ink dark:bg-socx-panel/70 dark:text-white"
}

const INTEL_TEXT_TONE: Record<IntelTone, string> = {
  danger: "text-rose-700 dark:text-rose-300",
  warning: "text-amber-700 dark:text-amber-300",
  success: "text-emerald-700 dark:text-emerald-300",
  neutral: "text-socx-ink dark:text-socx-muted-dark"
}

export interface UnifiedIntelReportProps {
  data: any
  copyPrefix?: string
  emptyMessage?: string
  excludedQuickFactLabels?: readonly string[]
  initialFieldCount?: number
}

const IntelFactValue: React.FC<{ fact: UnifiedIntelFact }> = ({ fact }) => {
  const lines = fact.value.split("\n")
  return (
    <>
      <span className="font-semibold">{fact.label}:</span>
      {lines.length === 1 ? (
        <> {fact.value}</>
      ) : (
        <span className="mt-1 block">
          {lines.map((line, index) => (
            <span key={`${line}-${index}`} className="block">
              • {line}
            </span>
          ))}
        </span>
      )}
    </>
  )
}

/** Shared result surface used by Bulk Check and IP/Subnet Intelligence. */
const UnifiedIntelReport: React.FC<UnifiedIntelReportProps> = ({
  data,
  copyPrefix = "",
  emptyMessage = "No structured intelligence available yet.",
  excludedQuickFactLabels = [],
  initialFieldCount = DEFAULT_INITIAL_INTEL_FACT_COUNT
}) => {
  const facts = useMemo(
    () => [
      ...buildUnifiedIntelFacts(data),
      ...buildSubnetAttributionFacts(data?.AbuseIPDB)
    ],
    [data]
  )
  const quickFactCandidates = useMemo(
    () => excludeUnifiedIntelFactLabels(facts, excludedQuickFactLabels),
    [excludedQuickFactLabels, facts]
  )
  const { initial: quickFacts, additional: additionalFacts } = useMemo(
    () => splitUnifiedIntelFacts(quickFactCandidates, initialFieldCount),
    [initialFieldCount, quickFactCandidates]
  )
  const report = useMemo(() => formatUnifiedIntelReport(data), [data])
  const displayReport = useMemo(() => formatUnifiedIntelFacts(facts), [facts])

  return (
    <div className="grid min-w-0 gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
      <div className="min-w-0 rounded-2xl border border-socx-border-light bg-socx-cloud-soft/40 px-4 py-3 dark:border-socx-border-dark dark:bg-socx-panel/50">
        <div className="flex items-center justify-between gap-2">
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
            Raw intel
          </p>
          <button
            type="button"
            disabled={!report}
            onClick={() =>
              writeIntelClipboardText(
                [copyPrefix.trim(), report].filter(Boolean).join("\n"),
                { successMessage: "✔️ Raw intelligence copied" }
              )
            }
            className="inline-flex items-center gap-1 rounded-full border border-socx-border-light px-2.5 py-1 text-[11px] font-semibold text-socx-muted transition hover:border-socx-accent hover:text-socx-accent disabled:cursor-not-allowed disabled:opacity-40 dark:border-socx-border-dark">
            <ClipboardDocumentListIcon className="h-3.5 w-3.5" />
            Copy
          </button>
        </div>
        <pre className="socx-scroll mt-2 whitespace-pre-wrap break-words break-all rounded-xl bg-white/70 px-3 py-2 text-[11px] dark:bg-socx-panel/70">
          {displayReport ? (
            displayReport.split("\n").map((line, index) => (
              <span
                key={`${line}-${index}`}
                className={`block ${INTEL_TEXT_TONE[classifyIntelTextLine(line)]}`}>
                {line || " "}
              </span>
            ))
          ) : (
            <span className={INTEL_TEXT_TONE.neutral}>{emptyMessage}</span>
          )}
        </pre>
      </div>

      <div className="min-w-0 rounded-2xl border border-dashed border-socx-border-light px-4 py-3 dark:border-socx-border-dark">
        <p className="text-xs font-semibold uppercase tracking-[0.2em] text-socx-muted dark:text-socx-muted-dark">
          Quick facts
        </p>
        {quickFactCandidates.length > 0 ? (
          <>
            <div className="mt-2 flex flex-wrap gap-2 text-xs">
              {quickFacts.map((fact, index) => (
                <span
                  key={`${fact.label}-${fact.value}-${index}`}
                  className={`min-w-0 max-w-full whitespace-pre-wrap [overflow-wrap:anywhere] rounded-xl px-3 py-1 ${INTEL_PILL_TONE[fact.tone]}`}>
                  <IntelFactValue fact={fact} />
                </span>
              ))}
            </div>
            {additionalFacts.length > 0 && (
              <details className="mt-3">
                <summary className="cursor-pointer text-xs font-semibold text-socx-muted hover:text-socx-accent dark:text-socx-muted-dark">
                  Show {additionalFacts.length} additional fact
                  {additionalFacts.length === 1 ? "" : "s"}
                </summary>
                <div className="mt-2 flex flex-wrap gap-2 text-xs">
                  {additionalFacts.map((fact, index) => (
                    <span
                      key={`${fact.label}-${fact.value}-additional-${index}`}
                      className={`min-w-0 max-w-full whitespace-pre-wrap [overflow-wrap:anywhere] rounded-xl px-3 py-1 ${INTEL_PILL_TONE[fact.tone]}`}>
                      <IntelFactValue fact={fact} />
                    </span>
                  ))}
                </div>
              </details>
            )}
          </>
        ) : (
          <p className="mt-2 text-xs text-socx-muted dark:text-socx-muted-dark">
            {emptyMessage}
          </p>
        )}
      </div>
    </div>
  )
}

export default UnifiedIntelReport

import type { Severity, TriageState } from "@/api/types";
import { cn } from "@/lib/utils";
import { SEVERITY_CLASSES, SEVERITY_LABEL } from "@/lib/severity";
import { severityChips } from "@/lib/hosts";
import { TRIAGE_CLASSES, TRIAGE_LABEL, TRIAGE_SHORT, triageChips } from "@/lib/triage";

/** Conteggi per triage di un host (solo gli stati diversi da "da valutare" e non a zero). */
export function TriageStrip({ by }: { by: Partial<Record<TriageState, number>> | null | undefined }) {
  const chips = triageChips(by);
  if (!chips.length) return null;
  return (
    <span className="flex flex-wrap items-center gap-1">
      {chips.map(({ state, n }) => (
        <span key={state} title={`${TRIAGE_LABEL[state]}: ${n}`} className={cn("inline-flex items-center rounded-full border px-1.5 text-[11px] leading-5 tabular-nums", TRIAGE_CLASSES[state])}>
          {n} {TRIAGE_SHORT[state]}
        </span>
      ))}
    </span>
  );
}

/** Conteggi per gravità di un host, come pastiglie colorate (solo quelle non a zero). */
export function SeverityStrip({ by }: { by: Partial<Record<Severity, number>> | null | undefined }) {
  return (
    <span className="flex flex-wrap items-center gap-1">
      {severityChips(by).map(({ severity, n }) => {
        const c = SEVERITY_CLASSES[severity];
        return (
          <span
            key={severity}
            title={`${SEVERITY_LABEL[severity]}: ${n}`}
            className={cn("inline-flex items-center gap-1 rounded-full border px-1.5 text-[11px] leading-5 tabular-nums", c.soft, c.border)}
          >
            <span className={cn("size-1.5 rounded-full", c.dot)} />
            {n}
          </span>
        );
      })}
    </span>
  );
}

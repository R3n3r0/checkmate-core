import type { Severity, TriageState } from "@/api/types";
import { cn } from "@/lib/utils";
import { SEVERITY_CLASSES, SEVERITY_KEY } from "@/lib/severity";
import { severityChips } from "@/lib/hosts";
import { TRIAGE_CLASSES, TRIAGE_KEY, TRIAGE_SHORT_KEY, triageChips } from "@/lib/triage";
import { useT } from "@/lib/i18n";

/** Conteggi per triage di un host (solo gli stati diversi da "da valutare" e non a zero). */
export function TriageStrip({ by }: { by: Partial<Record<TriageState, number>> | null | undefined }) {
  const t = useT();
  const chips = triageChips(by);
  if (!chips.length) return null;
  return (
    <span className="flex flex-wrap items-center gap-1">
      {chips.map(({ state, n }) => (
        <span key={state} title={`${t(TRIAGE_KEY[state])}: ${n}`} className={cn("inline-flex items-center rounded-full border px-1.5 text-[11px] leading-5 tabular-nums", TRIAGE_CLASSES[state])}>
          {n} {t(TRIAGE_SHORT_KEY[state])}
        </span>
      ))}
    </span>
  );
}

/** Conteggi per gravità di un host, come pastiglie colorate (solo quelle non a zero). */
export function SeverityStrip({ by }: { by: Partial<Record<Severity, number>> | null | undefined }) {
  const t = useT();
  return (
    <span className="flex flex-wrap items-center gap-1">
      {severityChips(by).map(({ severity, n }) => {
        const c = SEVERITY_CLASSES[severity];
        return (
          <span
            key={severity}
            title={`${t(SEVERITY_KEY[severity])}: ${n}`}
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

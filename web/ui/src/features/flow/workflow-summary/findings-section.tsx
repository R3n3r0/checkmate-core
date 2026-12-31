// Sezione "Finding aperti" del riepilogo workflow: conteggi per gravità e link al dettaglio.

import { Link } from "react-router";
import { SEVERITIES, SEVERITY_CLASSES, SEVERITY_KEY } from "@/lib/severity";
import { cn } from "@/lib/utils";
import { Section } from "./section";
import { useOpenFindings } from "./use-open-findings";
import { useT } from "@/lib/i18n";

export function FindingsSection({ wfId }: { wfId: number | null }) {
  const t = useT();
  const findings = useOpenFindings(wfId);
  const openTotal = findings.data ? SEVERITIES.reduce((s, k) => s + findings.data[k], 0) : 0;
  const saved = wfId != null;

  return (
    <Section
      title={t("fs.openFindings")}
      action={
        saved && openTotal > 0 ? (
          <Link to={`/findings?workflow_id=${wfId}`} className="text-[11px] text-primary hover:underline">
            {t("fs.viewAll")}
          </Link>
        ) : undefined
      }
    >
      {!saved ? (
        <p className="text-muted-foreground">—</p>
      ) : findings.error ? (
        <p className="text-muted-foreground">{t("fs.countsUnavailable")}</p>
      ) : !findings.data ? (
        <p className="text-muted-foreground">{t("common.loading")}</p>
      ) : !openTotal ? (
        <p className="text-muted-foreground">{t("fs.noOpenFindings")}</p>
      ) : (
        <div className="grid grid-cols-5 gap-1">
          {SEVERITIES.map((s) => (
            <div key={s} className={cn("rounded-md border px-1.5 py-1 text-center", findings.data[s] ? SEVERITY_CLASSES[s].border : "opacity-50")}>
              <div className={cn("text-sm font-semibold tabular-nums", findings.data[s] ? SEVERITY_CLASSES[s].text : "text-muted-foreground")}>{findings.data[s]}</div>
              <div className="text-[10px] text-muted-foreground">{t(SEVERITY_KEY[s])}</div>
            </div>
          ))}
        </div>
      )}
    </Section>
  );
}

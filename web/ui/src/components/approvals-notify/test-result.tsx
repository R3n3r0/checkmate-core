// Esito dell'invio di prova: riquadro verde con canale, destinazione e
// latenza se riuscito, rosso con il messaggio d'errore altrimenti.

import { CheckCircle2, XCircle } from "lucide-react";
import type { ApprovalsNotifyTestResult } from "@/api/types";
import { useT } from "@/lib/i18n";

export function TestResult({ test }: { test: ApprovalsNotifyTestResult }) {
  const t = useT();
  return (
    <div className={`flex gap-2 rounded-md border p-2 text-xs ${test.ok ? "border-emerald-500/30 bg-emerald-500/10" : "border-sev-critical/40 bg-sev-critical/10"}`}>
      {test.ok ? <CheckCircle2 className="size-4 shrink-0 text-emerald-500" /> : <XCircle className="size-4 shrink-0 text-sev-critical" />}
      <div className="space-y-0.5">
        {test.ok ? (
          <div>{t("an.testSent", { channel: test.channel, dest: test.destination, ms: test.latency_ms })}</div>
        ) : (
          <div>{t("an.testFail", { err: test.error ?? "" })}</div>
        )}
      </div>
    </div>
  );
}

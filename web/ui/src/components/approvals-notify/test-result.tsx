// Esito dell'invio di prova: riquadro verde con canale, destinazione e
// latenza se riuscito, rosso con il messaggio d'errore altrimenti.

import { CheckCircle2, XCircle } from "lucide-react";
import type { ApprovalsNotifyTestResult } from "@/api/types";

export function TestResult({ test }: { test: ApprovalsNotifyTestResult }) {
  return (
    <div className={`flex gap-2 rounded-md border p-2 text-xs ${test.ok ? "border-emerald-500/30 bg-emerald-500/10" : "border-sev-critical/40 bg-sev-critical/10"}`}>
      {test.ok ? <CheckCircle2 className="size-4 shrink-0 text-emerald-500" /> : <XCircle className="size-4 shrink-0 text-sev-critical" />}
      <div className="space-y-0.5">
        {test.ok ? (
          <div>
            Inviata sul canale <span className="font-mono">{test.channel}</span> verso <span className="font-mono">{test.destination}</span> in {test.latency_ms} ms.
          </div>
        ) : (
          <div>Invio non riuscito: {test.error}</div>
        )}
      </div>
    </div>
  );
}

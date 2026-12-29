import { CheckCircle2, XCircle } from "lucide-react";
import type { LlmTestResult } from "@/api/types";

// Esito della prova di connessione all'endpoint LLM.
export function TestResultBanner({ test }: { test: LlmTestResult }) {
  return (
    <div className={`flex gap-2 rounded-md border p-2 text-xs ${test.ok ? "border-emerald-500/30 bg-emerald-500/10" : "border-sev-critical/40 bg-sev-critical/10"}`}>
      {test.ok ? <CheckCircle2 className="size-4 shrink-0 text-emerald-500" /> : <XCircle className="size-4 shrink-0 text-sev-critical" />}
      <div className="space-y-0.5">
        {test.ok ? (
          <div>
            Connessione riuscita con <span className="font-mono">{test.endpoint}</span> in {test.latency_ms} ms: {test.models} modelli disponibili
            {test.model_found === true && <>, compreso <span className="font-mono">{test.model}</span></>}.
          </div>
        ) : (
          <div>Connessione non riuscita: {test.error}</div>
        )}
        {test.warning && <div className="text-sev-medium">{test.warning}</div>}
      </div>
    </div>
  );
}

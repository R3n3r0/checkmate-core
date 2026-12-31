import { CheckCircle2, XCircle } from "lucide-react";
import type { LlmTestResult } from "@/api/types";
import { useT } from "@/lib/i18n";

// Esito della prova di connessione all'endpoint LLM.
export function TestResultBanner({ test }: { test: LlmTestResult }) {
  const t = useT();
  return (
    <div className={`flex gap-2 rounded-md border p-2 text-xs ${test.ok ? "border-emerald-500/30 bg-emerald-500/10" : "border-sev-critical/40 bg-sev-critical/10"}`}>
      {test.ok ? <CheckCircle2 className="size-4 shrink-0 text-emerald-500" /> : <XCircle className="size-4 shrink-0 text-sev-critical" />}
      <div className="space-y-0.5">
        {test.ok ? (
          <div>
            {t("llm.testOk", { endpoint: test.endpoint, ms: test.latency_ms, n: test.models })}
            {test.model_found === true && t("llm.testModelFound", { model: test.model })}.
          </div>
        ) : (
          <div>{t("llm.testFail", { err: test.error ?? "" })}</div>
        )}
        {test.warning && <div className="text-sev-medium">{test.warning}</div>}
      </div>
    </div>
  );
}

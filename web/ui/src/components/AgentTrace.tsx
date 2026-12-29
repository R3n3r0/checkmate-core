// Uscita del nodo agente: il report del modello, gli avvisi del sistema e la
// traccia dei passi (strumento, bersagli, esito, decisione della policy,
// durata), con argomenti e
// uscite troncate espandibili. Il report è testo generato da un modello e lo
// si dice; le uscite degli strumenti sono dati degli host verificati.

import { useState } from "react";
import { AlertTriangle, Ban, Bot, CheckCircle2, ChevronRight, CircleSlash, ShieldAlert, XCircle } from "lucide-react";
import type { PluginOutput } from "@/api/types";
import { asAgentTrace, shortDuration, stepDeniedByPolicy, stoppedLabel, type AgentStep } from "@/features/agent/trace";
import { JsonViewer } from "./JsonViewer";
import { PolicyDecisionLine } from "./PolicyDecisionLine";
import { cn } from "@/lib/utils";

const STEP_STYLE: Record<string, { cls: string; label: string; Icon: typeof CheckCircle2 }> = {
  ok: { cls: "text-emerald-500 border-emerald-500/30 bg-emerald-500/10", label: "ok", Icon: CheckCircle2 },
  errore: { cls: "text-sev-critical border-sev-critical/30 bg-sev-critical/10", label: "errore", Icon: XCircle },
  rifiutato: { cls: "text-sev-high border-sev-high/30 bg-sev-high/10", label: "rifiutato", Icon: Ban },
  limite: { cls: "text-muted-foreground border-border bg-muted", label: "oltre il limite", Icon: CircleSlash },
};

function StepRow({ step }: { step: AgentStep }) {
  const [open, setOpen] = useState(step.status !== "ok");
  const s = STEP_STYLE[step.status] ?? STEP_STYLE.limite;
  const label = stepDeniedByPolicy(step) ? "rifiutato dalla policy" : s.label;
  return (
    <li className="rounded-md border">
      <button type="button" onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left">
        <ChevronRight className={cn("size-3.5 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />
        <span className="w-5 shrink-0 text-right font-mono text-[11px] text-muted-foreground">{step.n}</span>
        <span className="truncate font-mono text-xs">{step.tool}</span>
        {!!step.targets?.length && <span className="hidden truncate text-[11px] text-muted-foreground sm:inline">→ {step.targets.join(", ")}</span>}
        <span className="ml-auto flex shrink-0 items-center gap-2">
          {!!step.findings && <span className="text-[11px] text-muted-foreground">{step.findings} finding</span>}
          {step.policy?.solo_registra && (
            <span className="inline-flex items-center gap-1 text-[11px] text-sev-medium" title="In «solo registra»: la chiamata è partita, ma in «applica» la policy l'avrebbe negata">
              <ShieldAlert className="size-3" /> avrebbe negato
            </span>
          )}
          {step.status === "ok" && <span className="font-mono text-[11px] text-muted-foreground">{shortDuration(step.duration_ms)}</span>}
          <span className={cn("inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium", s.cls)}>
            <s.Icon className="size-3" />
            {label}
          </span>
        </span>
      </button>
      {open && (
        <div className="space-y-2 border-t p-2.5">
          {step.policy && <PolicyDecisionLine d={step.policy} />}
          {step.error && <pre className="rounded border border-sev-critical/30 bg-sev-critical/5 p-2 text-xs whitespace-pre-wrap text-sev-critical">{step.error}</pre>}
          {step.args && (
            <div>
              <div className="mb-1 text-[11px] font-medium text-muted-foreground">Argomenti (segreti redatti)</div>
              <JsonViewer value={step.args} className="max-h-40" />
            </div>
          )}
          {step.output && (
            <div>
              <div className="mb-1 text-[11px] font-medium text-muted-foreground">Uscita (troncata, dato non fidato)</div>
              <pre className="max-h-48 overflow-auto rounded bg-muted/40 p-2 font-mono text-[11px] break-all whitespace-pre-wrap">{step.output}</pre>
            </div>
          )}
          {step.status === "ok" && !step.looked && <p className="text-[11px] text-muted-foreground">Lo strumento non ha emesso finding: non conta per la copertura.</p>}
        </div>
      )}
    </li>
  );
}

export function AgentTrace({ output }: { output: PluginOutput | null }) {
  const data = output?.data ?? {};
  const report = typeof data.report === "string" ? data.report : "";
  const tr = asAgentTrace(data.result);
  if (!tr) {
    return report ? <pre className="rounded-md border bg-muted/40 p-3 text-xs whitespace-pre-wrap">{report}</pre> : <JsonViewer value={data} className="max-h-80" />;
  }
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
        <span className="inline-flex items-center gap-1 font-medium text-foreground">
          <Bot className="size-3.5" /> {stoppedLabel(tr.stopped)}
        </span>
        <span>
          {tr.model_calls} turni · {tr.tool_calls} chiamate{tr.rejected ? ` (${tr.rejected} rifiutate)` : ""}
          {tr.errors ? ` · ${tr.errors} errori` : ""}
        </span>
        <span>{shortDuration(tr.duration_ms)}</span>
        {tr.model && (
          <span className="font-mono" title={tr.endpoint}>
            {tr.provider}/{tr.model}
          </span>
        )}
        <span>
          {tr.findings} finding su <span className="font-mono">{tr.findings_port || "—"}</span>
        </span>
      </div>

      {!!tr.warnings?.length && (
        <ul className="space-y-1 rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">
          {tr.warnings.map((w, i) => (
            <li key={i} className="flex gap-1.5">
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-sev-medium" />
              <span>{w}</span>
            </li>
          ))}
        </ul>
      )}

      {report && (
        <div>
          <div className="mb-1 text-[11px] font-medium text-muted-foreground">Report (generato dal modello, da verificare)</div>
          <pre className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-3 text-xs whitespace-pre-wrap">{report}</pre>
        </div>
      )}

      <div>
        <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-muted-foreground">
          <span>Passi</span>
          <span>
            copertura{" "}
            {tr.coverage.complete ? (
              <span className="text-emerald-500">completa</span>
            ) : (
              <span className="text-sev-medium" title={tr.coverage.missing?.join("\n")}>
                incompleta ({tr.coverage.missing?.length ?? 0} mancanti)
              </span>
            )}
          </span>
        </div>
        {tr.steps.length ? (
          <ol className="space-y-1">
            {tr.steps.map((s) => (
              <StepRow key={s.n} step={s} />
            ))}
          </ol>
        ) : (
          <p className="text-xs text-muted-foreground">Nessuno strumento chiamato.</p>
        )}
      </div>
    </div>
  );
}

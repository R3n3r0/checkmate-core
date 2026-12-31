// Il piano ReWOO del nodo planner (planner@builtin), come lo si legge nel
// dettaglio del run: obiettivo, perimetro dell'ingaggio, i task con il loro
// tipo (ricognizione o azione offensiva), lo strumento, il bersaglio e
// l'anteprima di cosa deciderebbe la policy. Le azioni offensive sono marcate
// «da approvare»: diventano NODI del flow gated, mai tool-call dell'agente.
//
// L'obiettivo di ogni task è testo scritto dal modello (dato non fidato): si
// mostra come tale, mai eseguito. Il piano è dati; l'esecuzione la fa l'engine
// fanendo i task sull'iterazione nativa, ri-validando perimetro e policy al
// lancio (le finestre si valutano all'ora di esecuzione).

import { useState } from "react";
import { Bot, ChevronRight, ListChecks, ShieldAlert, Target } from "lucide-react";
import type { PluginOutput } from "@/api/types";
import { asPlan, type PlanTask } from "@/features/orchestration/plan";
import { asAgentTrace } from "@/features/agent/trace";
import { PolicyDecisionLine } from "./PolicyDecisionLine";
import { AgentTrace } from "./AgentTrace";
import { JsonViewer } from "./JsonViewer";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

function TaskRow({ task }: { task: PlanTask }) {
  const t = useT();
  const offensivo = task.da_gated || task.tipo === "offensivo";
  const [open, setOpen] = useState(offensivo);
  return (
    <li className="rounded-md border">
      <button type="button" onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left">
        <ChevronRight className={cn("size-3.5 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />
        <span className="w-5 shrink-0 text-right font-mono text-[11px] text-muted-foreground">{task.n}</span>
        <span
          className={cn(
            "inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium",
            offensivo ? "border-sev-high/30 bg-sev-high/10 text-sev-high" : "border-border bg-muted text-muted-foreground",
          )}
        >
          {offensivo ? <ShieldAlert className="size-3" /> : <Bot className="size-3" />}
          {offensivo ? t("pv.offensive") : t("pv.recon")}
        </span>
        <span className="truncate font-mono text-xs">{task.strumento}</span>
        {task.bersaglio && (
          <span className="hidden items-center gap-1 truncate text-[11px] text-muted-foreground sm:inline-flex">
            <Target className="size-3" /> {task.bersaglio}
          </span>
        )}
        {offensivo && <span className="ml-auto shrink-0 text-[11px] font-medium text-sev-high">{t("pv.toApprove")}</span>}
      </button>
      {open && (
        <div className="space-y-2 border-t p-2.5">
          <div className="text-[11px] text-muted-foreground">
            {t("pv.flowNode")}<span className="font-mono text-foreground">{task.nodo}</span>
            {offensivo && t("pv.flowNodeGated")}
          </div>
          {task.obiettivo && (
            <div>
              <div className="mb-1 text-[11px] font-medium text-muted-foreground">{t("pv.taskObjective")}</div>
              <pre className="max-h-40 overflow-auto rounded bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap break-words">{task.obiettivo}</pre>
            </div>
          )}
          {task.policy ? (
            <div>
              <div className="mb-1 text-[11px] font-medium text-muted-foreground">{t("pv.policyPreview")}</div>
              <PolicyDecisionLine d={task.policy} />
            </div>
          ) : null}
        </div>
      )}
    </li>
  );
}

export function PlanView({ output }: { output: PluginOutput | null }) {
  const t = useT();
  const data = output?.data ?? {};
  const plan = asPlan(data.plan);
  if (!plan) {
    const report = typeof data.report === "string" ? data.report : "";
    return report ? (
      <pre className="rounded-md border bg-muted/40 p-3 text-xs whitespace-pre-wrap">{report}</pre>
    ) : (
      <JsonViewer value={data} className="max-h-80" />
    );
  }
  // Un output del planner può portare anche una traccia del worker (data.result):
  // in quel caso la si mostra con lo stesso componente del nodo agente.
  const trace = asAgentTrace(data.result);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
        <span className="inline-flex items-center gap-1 font-medium text-foreground">
          <ListChecks className="size-3.5" /> {t("pv.planHeader", { id: plan.ingaggio_id, rev: plan.ingaggio_versione })}
        </span>
        <span>
          {t("pv.counts", { n: plan.compiti.length, recon: plan.recon, off: plan.offensivi })}
        </span>
        <span>
          {plan.generate_calls === 1 ? t("pv.modelCallsOne", { n: plan.generate_calls }) : t("pv.modelCallsMany", { n: plan.generate_calls })}
        </span>
        {plan.model && (
          <span className="font-mono" title={plan.endpoint}>
            {plan.model}
          </span>
        )}
      </div>

      {plan.objective && (
        <div>
          <div className="mb-1 text-[11px] font-medium text-muted-foreground">{t("pv.objective")}</div>
          <p className="text-xs whitespace-pre-wrap">{plan.objective}</p>
        </div>
      )}

      {plan.perimetro.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="font-medium text-muted-foreground">{t("pv.perimeter")}</span>
          {plan.perimetro.map((p) => (
            <code key={p} className="rounded bg-muted px-1.5 py-0.5 font-mono">
              {p}
            </code>
          ))}
        </div>
      )}

      {plan.troncato && (
        <p className="rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs text-sev-medium">
          {t("pv.truncated")}
        </p>
      )}

      {plan.avvisi.length > 0 && (
        <ul className="space-y-1 rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">
          {plan.avvisi.map((w, i) => (
            <li key={i}>{w}</li>
          ))}
        </ul>
      )}

      <div>
        <div className="mb-1 text-[11px] font-medium text-muted-foreground">{t("pv.tasks")}</div>
        {plan.compiti.length ? (
          <ol className="space-y-1">
            {plan.compiti.map((task) => (
              <TaskRow key={task.n} task={task} />
            ))}
          </ol>
        ) : (
          <p className="text-xs text-muted-foreground">{t("pv.noTasks")}</p>
        )}
      </div>

      {plan.memoria.length > 0 && (
        <div>
          <div className="mb-1 text-[11px] font-medium text-muted-foreground">{t("pv.memory")}</div>
          <ul className="space-y-0.5 text-[11px] text-muted-foreground">
            {plan.memoria.map((m) => (
              <li key={m.id} className="font-mono">
                {m.kind}:{m.id} · {m.punteggio.toFixed(2)}
              </li>
            ))}
          </ul>
        </div>
      )}

      {trace && (
        <div>
          <div className="mb-1 text-[11px] font-medium text-muted-foreground">{t("pv.workerTrace")}</div>
          <AgentTrace output={output} />
        </div>
      )}
    </div>
  );
}

// Risultati di un'esecuzione, nodo per nodo. Un nodo dentro un ciclo ha più
// giri: si mostrano tutti, ciascuno con il suo esito e il suo output, resi
// secondo manifest.ui del plugin (tabella, testo, severità…). Un run ripreso
// segna i nodi che non ha rieseguito («riusato»); un run fallito offre
// «Riprendi».

import { useState } from "react";
import { Link } from "react-router";
import { ChevronRight, Hourglass, Loader2, Repeat, RotateCcw, ShieldAlert, Sigma } from "lucide-react";
import type { Plugin, RunResponse } from "@/api/types";
import { Button } from "@/components/ui/button";
import { RunStatusBadge } from "./badges";
import { ResultView, asOutput } from "./ResultView";
import { PolicyDecisionLine } from "./PolicyDecisionLine";
import { cn } from "@/lib/utils";
import { formatParams } from "@/lib/params";

export interface RunNodeInfo {
  id: number;
  name: string;
  plugin_id: string;
}

function NodeBlock({ node, run, plugin, defaultOpen }: { node: RunNodeInfo; run: RunResponse; plugin?: Plugin; defaultOpen: boolean }) {
  const giri = run.node_runs.filter((r) => r.node_id === node.id);
  const [open, setOpen] = useState(defaultOpen);
  const [giro, setGiro] = useState(0);
  if (!giri.length) return null;
  const status = giri.some((g) => g.status === "FAILED")
    ? "FAILED"
    : giri.some((g) => g.status === "WAITING")
      ? "WAITING"
      : giri.every((g) => g.status === "SKIPPED")
        ? "SKIPPED"
        : "SUCCESS";
  const reused = giri.every((g) => g.reused);
  const g = giri[Math.min(giro, giri.length - 1)];
  const out = asOutput(g.output);
  return (
    <div className={cn("rounded-lg border", reused && "border-dashed")}>
      <button type="button" onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 px-3 py-2 text-left">
        <ChevronRight className={cn("size-4 text-muted-foreground transition-transform", open && "rotate-90")} />
        <span className="font-medium">{node.name}</span>
        <span className="hidden font-mono text-xs text-muted-foreground sm:inline">{node.plugin_id}</span>
        {plugin?.manifest.collects && (
          <span className="inline-flex items-center gap-1 rounded border px-1.5 text-[11px] text-muted-foreground" title="Aggrega i giri del ciclo: gira una volta sola alla fine">
            <Sigma className="size-3" /> raccoglie
          </span>
        )}
        {giri.length > 1 && (
          <span className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-1.5 text-[11px] text-primary" title="Il nodo sta a valle di un nodo che itera">
            <Repeat className="size-3" /> {giri.length} giri
          </span>
        )}
        {giri.some((x) => x.status === "WAITING" && x.policy?.approvazione) && (
          <span
            className="inline-flex items-center gap-1 rounded border border-sev-medium/40 bg-sev-medium/10 px-1.5 text-[11px] text-sev-medium"
            title="Una regola di policy chiede un'approvazione prima che il nodo parta: il run prosegue quando un'altra persona decide nella pagina Approvazioni."
          >
            <Hourglass className="size-3" /> attende approvazione (policy)
          </span>
        )}
        {giri.some((x) => x.policy?.solo_registra) && (
          <span
            className="inline-flex items-center gap-1 rounded border border-sev-medium/40 bg-sev-medium/10 px-1.5 text-[11px] text-sev-medium"
            title="Il team è in «solo registra» sui bersagli: il nodo è partito, ma in «applica» la policy l'avrebbe negato. Il motivo è nel dettaglio."
          >
            <ShieldAlert className="size-3" /> avrebbe negato
          </span>
        )}
        {reused && (
          <span
            className="inline-flex items-center gap-1 rounded border border-dashed px-1.5 text-[11px] text-muted-foreground"
            title="Esito riusato dal run ripreso: il nodo non è stato rieseguito. I suoi finding restano aperti ma non vengono risolti da questo run."
          >
            <RotateCcw className="size-3" /> riusato
          </span>
        )}
        <span className="ml-auto">
          <RunStatusBadge status={status} />
        </span>
      </button>
      {open && (
        <div className="space-y-3 border-t p-3">
          {giri.length > 1 && (
            <div className="flex flex-wrap gap-1">
              {giri.map((x, i) => (
                <button
                  key={i}
                  type="button"
                  onClick={() => setGiro(i)}
                  className={cn(
                    "rounded border px-2 py-0.5 font-mono text-[11px]",
                    i === giro ? "border-primary bg-primary/10 text-primary" : "text-muted-foreground hover:bg-accent",
                    x.status === "FAILED" && "border-sev-critical/50 text-sev-critical",
                  )}
                >
                  giro {x.iteration || i + 1}
                </button>
              ))}
            </div>
          )}
          {g.policy && <PolicyDecisionLine d={g.policy} />}
          {g.reused && <p className="text-xs text-muted-foreground">Esito ripreso dall'esecuzione #{run.resumed_from}: il nodo non è stato rieseguito.</p>}
          {g.status === "SKIPPED" && <p className="text-xs text-muted-foreground">Saltato: nessun dato è arrivato dagli ingressi.</p>}
          {g.error && g.status !== "WAITING" && (
            <pre className="rounded-md border border-sev-critical/40 bg-sev-critical/10 p-2 text-xs whitespace-pre-wrap text-sev-critical">{g.error}</pre>
          )}
          {g.status === "WAITING" && (
            <p className="text-xs text-sev-medium">
              {g.policy?.approvazione ? "Il nodo non è partito: la policy chiede un'approvazione. " : ""}
              {g.error || "In attesa di approvazione."}
            </p>
          )}
          {out && (out.data || out.render) ? <ResultView ui={plugin?.manifest.ui} output={out} /> : null}
          {out?.items && <p className="text-xs text-muted-foreground">Ha chiesto {out.items.length} giri sulla porta «{out.items_port || "prima uscita"}».</p>}
        </div>
      )}
    </div>
  );
}

export function RunResults({
  run,
  nodes,
  plugins,
  onResume,
  resuming,
}: {
  run: RunResponse;
  nodes: RunNodeInfo[];
  plugins: Plugin[];
  /** Se impostata, un run fallito mostra «Riprendi». */
  onResume?: () => void;
  resuming?: boolean;
}) {
  const byId = new Map(plugins.map((p) => [p.id, p]));
  // Ordine dei node_runs: topologico, con i giri di un ciclo in ordine di
  // elemento, anche quando i rami indipendenti girano in parallelo.
  const order = [...new Set(run.node_runs.map((r) => r.node_id))];
  const known = order.map((id) => nodes.find((n) => n.id === id) ?? { id, name: `nodo #${id}`, plugin_id: "" });
  const reused = new Set(run.node_runs.filter((r) => r.reused).map((r) => r.node_id)).size;
  const inCorso = run.status === "RUNNING" || run.status === "PENDING";
  return (
    <div className="space-y-2">
      {run.status === "FAILED" && onResume && (
        <div className="flex items-center gap-3 rounded-md border bg-muted/40 p-2">
          <p className="flex-1 text-xs text-muted-foreground">Riprendendo, i nodi riusciti vengono riusati e si rieseguono solo quelli falliti o non arrivati, e ciò che sta a valle.</p>
          <Button size="sm" variant="outline" onClick={onResume} disabled={resuming}>
            {resuming ? <Loader2 className="animate-spin" /> : <RotateCcw />} Riprendi
          </Button>
        </div>
      )}
      {(run.params || run.trigger_id != null) && (
        <p className="text-xs text-muted-foreground">
          {run.trigger_id != null && <>Lanciata dal trigger #{run.trigger_id}{run.params ? " · " : ""}</>}
          {run.params && (
            <>
              Parametri: <code className="break-all">{formatParams(run.params)}</code>
            </>
          )}
        </p>
      )}
      {run.resumed_from != null && (
        <p className="text-xs text-muted-foreground">
          Ripresa dell'esecuzione #{run.resumed_from}
          {reused > 0 ? `: ${reused} ${reused === 1 ? "nodo riusato" : "nodi riusati"}, non rieseguiti.` : "."}
        </p>
      )}
      {inCorso && (
        <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <Loader2 className="size-3 animate-spin" /> In corso: compaiono i nodi già conclusi. I rami indipendenti girano in parallelo, quindi più nodi possono finire insieme.
        </p>
      )}
      {run.status === "WAITING" && (
        <div className="flex items-center gap-3 rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2">
          <Hourglass className="size-4 shrink-0 text-sev-medium" />
          <p className="flex-1 text-xs">
            Il run è fermo su un nodo approval-gate: prosegue da solo, da dove si era fermato, quando qualcuno approva o rifiuta. {run.error}
          </p>
          <Button size="sm" variant="outline" asChild>
            <Link to={`/approvals?run_id=${run.id}`}>Approvazioni</Link>
          </Button>
        </div>
      )}
      {run.error && run.status !== "WAITING" && (
        <pre className="rounded-md border border-sev-critical/40 bg-sev-critical/10 p-2 text-xs whitespace-pre-wrap text-sev-critical">{run.error}</pre>
      )}
      {known.map((n, i) => (
        <NodeBlock key={n.id} node={n} run={run} plugin={byId.get(n.plugin_id)} defaultOpen={i === known.length - 1 || run.node_runs.some((r) => r.node_id === n.id && r.status === "FAILED")} />
      ))}
      {!known.length && <p className="text-sm text-muted-foreground">{inCorso ? "Nessun nodo ancora concluso." : "Nessun nodo eseguito."}</p>}
    </div>
  );
}

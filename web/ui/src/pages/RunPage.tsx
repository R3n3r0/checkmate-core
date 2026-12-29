// Risultato di un'esecuzione: il riepilogo di tutti i nodi messi insieme, i
// finding che il run ha trovato e, nodo per nodo, esito e output.

import { useState } from "react";
import { Link, useParams } from "react-router";
import { Archive } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { ErrorState, RowsSkeleton } from "@/components/states";
import { RunResults } from "@/components/RunResults";
import { RunDigestView } from "@/components/RunDigestView";
import { useApiQuery, useEngagements, usePermissions, usePlugins, useRuns, useWorkflow } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { Severity } from "@/api/types";
import { filterFindings, isConcluded, previousRun } from "@/lib/runs";
import { RunActions } from "./run-page/actions";
import { RunMeta } from "./run-page/meta";
import { RunFindings } from "./run-page/findings";

export default function RunPage() {
  const runId = Number(useParams().runId);
  const run = useApiQuery(["run", runId], () => ep.getRun(runId), {
    enabled: runId > 0,
    refetchInterval: (x) => (x.state.data && !isConcluded(x.state.data.status) ? (x.state.data.status === "WAITING" ? 10_000 : 2000) : false),
  });
  const r = run.data;
  const concluded = !!r && isConcluded(r.status);
  const summary = useApiQuery(["run-summary", runId], () => ep.getRunSummary(runId), { enabled: concluded });
  const wf = useWorkflow(r?.workflow_id ?? null);
  const runs = useRuns(r?.workflow_id ?? null);
  const plugins = usePlugins();
  const engagements = useEngagements();
  const { write } = usePermissions();
  const [sev, setSev] = useState<Severity | "">("");
  const [text, setText] = useState("");

  if (!(runId > 0)) return <ErrorState error={new Error("ID dell'esecuzione non valido")} />;
  if (run.error) return <ErrorState error={run.error} onRetry={() => run.refetch()} />;
  if (!r) return <RowsSkeleton rows={8} />;

  const digest = summary.data?.summary ?? r.summary;
  const pruned = r.output_pruned || summary.data?.output_pruned;
  const prev = concluded && !pruned ? previousRun(runs.data ?? [], r) : undefined;
  const nodeName = new Map((wf.data?.nodes ?? []).map((n) => [n.id, n.name]));
  const findings = filterFindings(summary.data?.findings ?? [], sev, text);
  const durata = digest?.duration_ms ?? (r.finished_at ? new Date(r.finished_at).getTime() - new Date(r.started_at).getTime() : undefined);
  const ingaggio = r.ingaggio_id ? (engagements.data ?? []).find((e) => e.id === r.ingaggio_id) : undefined;
  const ingaggioStale = ingaggio != null && r.ingaggio_versione != null && r.ingaggio_versione < ingaggio.versione;

  return (
    <>
      <PageHeader
        title={`Esecuzione #${r.id}`}
        description={wf.data ? `Workflow «${wf.data.name}»` : `Workflow #${r.workflow_id}`}
        actions={<RunActions run={r} prev={prev} write={write} pruned={pruned} />}
      />

      <RunMeta run={r} durata={durata} ingaggio={ingaggio} ingaggioStale={ingaggioStale} />

      {pruned && (
        <div className="mb-4 flex items-start gap-2 rounded-md border bg-muted/40 p-3 text-sm">
          <Archive className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
          <p>
            Questa esecuzione è vecchia: l'output dettagliato dei nodi è stato tolto dalla pulizia dei run vecchi. Restano il riepilogo qui sotto, gli esiti, le durate e gli errori dei nodi. I finding sono ancora tutti nella pagina{" "}
            <Link to={`/findings?workflow_id=${r.workflow_id}`} className="text-primary hover:underline">
              Finding
            </Link>
            .
          </p>
        </div>
      )}

      <section className="mb-6">
        <h3 className="mb-2 text-sm font-semibold">Riepilogo</h3>
        {digest ? (
          <RunDigestView d={digest} workflowId={r.workflow_id} runId={r.id} pruned={pruned} onSeverity={(s) => setSev((x) => (x === s ? "" : s))} />
        ) : concluded ? (
          summary.error ? <ErrorState error={summary.error} /> : <RowsSkeleton rows={3} />
        ) : (
          <p className="text-sm text-muted-foreground">Il riepilogo compare quando l'esecuzione è conclusa.</p>
        )}
      </section>

      {concluded && !pruned && (
        <RunFindings
          error={summary.error}
          data={summary.data}
          findings={findings}
          nodeName={nodeName}
          sev={sev}
          setSev={setSev}
          text={text}
          setText={setText}
        />
      )}

      <section>
        <h3 className="mb-2 text-sm font-semibold">Nodi</h3>
        <RunResults run={r} nodes={wf.data?.nodes ?? []} plugins={plugins.data ?? []} />
      </section>
    </>
  );
}

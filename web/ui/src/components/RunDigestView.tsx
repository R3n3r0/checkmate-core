// Riepilogo di un run: l'aggregato di tutti i nodi. Quanti finding hanno
// trovato e di che gravità, cosa il run ha cambiato nello storico dei
// finding, come sono andati i nodi, quali host ha toccato.

import { Link } from "react-router";
import type { RunDigest, RunStatus, Severity } from "@/api/types";
import { RunStatusBadge, SeverityStrip } from "@/components/badges";
import { SEVERITIES, SEVERITY_CLASSES, SEVERITY_LABEL } from "@/lib/severity";
import { cn } from "@/lib/utils";

const EVENTS: { key: keyof RunDigest["events"]; label: string; title: string; cls: string }[] = [
  { key: "new", label: "Nuovi", title: "Finding visti per la prima volta con questo run", cls: "text-sev-high" },
  { key: "reopened", label: "Riaperti", title: "Finding risolti che questo run ha visto di nuovo", cls: "text-sev-medium" },
  { key: "changed", label: "Cambiati", title: "Finding ancora aperti con gravità o titolo diversi", cls: "text-sev-low" },
  { key: "resolved", label: "Risolti", title: "Finding che questo run, riuscito, non ha più visto: chiusi", cls: "text-emerald-500" },
];

/** Pastiglie per gravità di un riepilogo, compatte (per le righe dello storico). */
export function DigestStrip({ d }: { d: RunDigest | undefined }) {
  if (!d) return <span className="text-xs text-muted-foreground">—</span>;
  if (!d.findings) return <span className="text-xs text-muted-foreground">0</span>;
  return <SeverityStrip by={d.by_severity} />;
}

/** Nuovi e risolti di un riepilogo, compatti. */
export function DigestEvents({ d }: { d: RunDigest | undefined }) {
  if (!d) return null;
  const { new: nuovi, resolved, reopened } = d.events;
  if (!nuovi && !resolved && !reopened) return <span className="text-xs text-muted-foreground">nessun cambio</span>;
  return (
    <span className="inline-flex gap-2 text-xs tabular-nums">
      {nuovi > 0 && <span className="text-sev-high" title="Finding nuovi">+{nuovi} nuovi</span>}
      {reopened > 0 && <span className="text-sev-medium" title="Finding riaperti">↺{reopened}</span>}
      {resolved > 0 && <span className="text-emerald-500" title="Finding risolti">−{resolved} risolti</span>}
    </span>
  );
}

export function RunDigestView({
  d,
  workflowId,
  runId,
  pruned,
  onSeverity,
}: {
  d: RunDigest;
  workflowId?: number;
  /** Con runId, e finché il run ha l'output, il link ai soli finding di questa esecuzione. */
  runId?: number;
  pruned?: boolean;
  onSeverity?: (s: Severity) => void;
}) {
  const nodi = Object.entries(d.nodes).filter(([, n]) => (n ?? 0) > 0) as [RunStatus, number][];
  return (
    <div className="grid gap-3 md:grid-cols-3">
      <section className="rounded-lg border p-3">
        <h3 className="text-xs font-medium text-muted-foreground">Finding trovati dai nodi</h3>
        <p className="mt-1 text-2xl font-semibold tabular-nums">{d.findings}</p>
        <ul className="mt-2 space-y-1">
          {SEVERITIES.map((s) => (
            <li key={s}>
              <button
                type="button"
                disabled={!onSeverity || !d.by_severity[s]}
                onClick={() => onSeverity?.(s)}
                className="flex w-full items-center gap-2 rounded px-1 text-left text-xs enabled:hover:bg-accent disabled:cursor-default"
              >
                <span className={cn("size-2 rounded-full", SEVERITY_CLASSES[s].dot)} />
                <span className="flex-1">{SEVERITY_LABEL[s]}</span>
                <span className={cn("tabular-nums", d.by_severity[s] ? SEVERITY_CLASSES[s].text : "text-muted-foreground")}>{d.by_severity[s]}</span>
              </button>
            </li>
          ))}
        </ul>
        {runId != null && !pruned && d.findings > 0 && (
          <Link to={`/findings?run_id=${runId}&status=all&triage=all`} className="mt-2 inline-block text-xs text-primary hover:underline">
            Apri nella pagina Finding, con triage e storia →
          </Link>
        )}
      </section>
      <section className="rounded-lg border p-3">
        <h3 className="text-xs font-medium text-muted-foreground">Cosa è cambiato nello storico</h3>
        <ul className="mt-2 grid grid-cols-2 gap-2">
          {EVENTS.map((e) => (
            <li key={e.key} title={e.title} className="rounded-md bg-muted/40 px-2 py-1.5">
              <div className={cn("text-lg font-semibold tabular-nums", d.events[e.key] ? e.cls : "text-muted-foreground")}>{d.events[e.key]}</div>
              <div className="text-[11px] text-muted-foreground">{e.label}</div>
            </li>
          ))}
        </ul>
        {workflowId != null && (
          <Link to={`/findings?workflow_id=${workflowId}`} className="mt-2 inline-block text-xs text-primary hover:underline">
            Finding aperti del workflow →
          </Link>
        )}
      </section>
      <section className="space-y-3 rounded-lg border p-3">
        <div>
          <h3 className="text-xs font-medium text-muted-foreground">Nodi</h3>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {nodi.length ? nodi.map(([st, n]) => (
              <span key={st} className="inline-flex items-center gap-1 text-xs">
                <RunStatusBadge status={st} /> <span className="tabular-nums">{n}</span>
              </span>
            )) : <span className="text-xs text-muted-foreground">—</span>}
          </div>
          {!!d.reused && <p className="mt-1 text-[11px] text-muted-foreground">{d.reused} riusati dal run ripreso</p>}
        </div>
        <div>
          <h3 className="text-xs font-medium text-muted-foreground">Host toccati ({d.host_count})</h3>
          {d.hosts.length ? (
            <ul className="mt-1 flex flex-wrap gap-1">
              {d.hosts.map((h) => (
                <li key={h}>
                  <Link to={`/findings?host=${encodeURIComponent(h)}`} className="rounded border px-1.5 font-mono text-[11px] hover:bg-accent">
                    {h}
                  </Link>
                </li>
              ))}
              {d.host_count > d.hosts.length && <li className="text-[11px] text-muted-foreground">e altri {d.host_count - d.hosts.length}</li>}
            </ul>
          ) : (
            <p className="mt-1 text-xs text-muted-foreground">Nessuno.</p>
          )}
        </div>
        <div className="text-xs">
          <span className="text-muted-foreground">Asset scoperti: </span>
          {d.assets_discovered ? (
            <Link to="/hosts?status=discovered" className="text-primary hover:underline">
              {d.assets_discovered} da confermare
            </Link>
          ) : (
            "0"
          )}
        </div>
      </section>
    </div>
  );
}

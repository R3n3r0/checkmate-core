// Rendering dichiarativo dell'output di un plugin, guidato da manifest.ui: il
// plugin non spedisce codice nel browser, dice solo come guardare i dati.

import { lazy, Suspense } from "react";
import type { PluginOutput, ResultUI } from "@/api/types";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { JsonViewer } from "./JsonViewer";
import { AgentTrace } from "./AgentTrace";
import { PlanView } from "./PlanView";
import { SeverityBadge } from "./badges";
import { isSeverity } from "@/lib/severity";
import { graphFromRender } from "@/features/graph/resultGraph";
import { galleryFromRender, type GalleryData } from "@/features/gallery/gallery";
import { useT } from "@/lib/i18n";

// React Flow in un chunk a parte: serve solo a chi guarda un risultato a grafo.
const ResultGraph = lazy(() => import("./ResultGraph"));

/** L'output di un node_run arriva come oggetto o, da alcuni percorsi, come stringa JSON. */
export function asOutput(o: PluginOutput | string | null | undefined): PluginOutput | null {
  if (o == null) return null;
  if (typeof o === "string") {
    try {
      return JSON.parse(o) as PluginOutput;
    } catch {
      return { data: { text: o } };
    }
  }
  return o;
}

function Cell({ v }: { v: unknown }) {
  const t = useT();
  if (typeof v === "boolean") {
    return v ? (
      <span className="inline-flex items-center gap-1.5 text-emerald-500">
        <span className="size-1.5 rounded-full bg-emerald-500" />
        {t("rv.open")}
      </span>
    ) : (
      <span className="text-muted-foreground">{t("rv.closed")}</span>
    );
  }
  if (v !== null && typeof v === "object") return <code className="text-xs">{JSON.stringify(v)}</code>;
  return <>{v == null ? "—" : String(v)}</>;
}

// Le immagini di web-screenshot: data: URI già verificati (solo PNG e JPEG),
// in un <img> senza link verso i siti.
function Gallery({ g }: { g: GalleryData }) {
  const t = useT();
  return (
    <div className="space-y-3">
      {g.images.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2">
          {g.images.map((im, i) => (
            <figure key={i} className="overflow-hidden rounded-md border">
              <img src={im.src} alt={im.title ?? im.url} loading="lazy" className="block w-full bg-muted/30" />
              <figcaption className="space-y-0.5 p-2 text-xs">
                <div className="flex items-center gap-2">
                  {im.status != null && <code className="rounded bg-muted px-1">{im.status}</code>}
                  <b className="truncate">{im.title ?? "—"}</b>
                </div>
                <div className="truncate font-mono text-muted-foreground" title={im.finalUrl ?? im.url}>
                  {im.url}
                  {im.finalUrl && im.finalUrl !== im.url ? ` → ${im.finalUrl}` : ""}
                </div>
              </figcaption>
            </figure>
          ))}
        </div>
      )}
      {g.failures.length > 0 && (
        <ul className="space-y-1 rounded-md border p-2 text-xs">
          {g.failures.map((f, i) => (
            <li key={i} className="font-mono">
              <span className="text-muted-foreground">{f.url}</span> — {f.error}
            </li>
          ))}
        </ul>
      )}
      {g.dropped > 0 && <p className="text-xs text-muted-foreground">{t("rv.galleryDropped", { n: g.dropped })}</p>}
    </div>
  );
}

export function ResultView({ ui, output }: { ui?: ResultUI; output: PluginOutput | null }) {
  const render = (output?.render ?? {}) as Record<string, unknown>;
  const type = ui?.type ?? "json";

  // Il nodo agente: report, avvisi e la traccia dei passi.
  if (type === "agent") return <AgentTrace output={output} />;

  // L'orchestrazione ReWOO: il piano di task del planner, con tipo, strumento,
  // bersaglio, anteprima della policy e le azioni offensive marcate «da approvare».
  if (type === "rewoo") return <PlanView output={output} />;

  if (type === "table" && Array.isArray(render.rows) && render.rows.length) {
    const rows = render.rows as Record<string, unknown>[];
    const cols = ui?.columns?.length ? ui.columns : Object.keys(rows[0] ?? {});
    return (
      <div className="rounded-md border overflow-auto max-h-80">
        <Table>
          <TableHeader>
            <TableRow>
              {cols.map((c) => (
                <TableHead key={c} className="h-8 text-xs">
                  {c}
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((r, i) => (
              <TableRow key={i}>
                {cols.map((c) => (
                  <TableCell key={c} className="py-1.5 font-mono text-xs">
                    <Cell v={r[c]} />
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    );
  }

  // Nodi e archi (exposure-graph, api-surface), o le relazioni della porta
  // convenzionale: senza nulla da disegnare si ripiega sul JSON.
  if (type === "graph") {
    const g = graphFromRender(output?.render);
    if (g) {
      return (
        <Suspense fallback={<div className="h-96 rounded-md border bg-muted/30" aria-busy="true" />}>
          <ResultGraph graph={g} />
        </Suspense>
      );
    }
  }

  if (type === "gallery") {
    const g = galleryFromRender(output?.render);
    if (g) return <Gallery g={g} />;
  }

  // Il livello è l'unica cosa che si guarda davvero in un allarme: va letto a
  // colpo d'occhio, non cercato dentro un JSON.
  if (type === "severity" && isSeverity(render.severity)) {
    return (
      <div className="space-y-2 rounded-md border p-3">
        <div className="flex items-center gap-2">
          <SeverityBadge severity={render.severity} />
          {typeof render.title === "string" && <b className="text-sm">{render.title}</b>}
        </div>
        {render.text != null && <p className="text-sm whitespace-pre-wrap text-muted-foreground">{String(render.text)}</p>}
      </div>
    );
  }

  if ((type === "text" || type === "severity") && render.text != null) {
    return <pre className="rounded-md border bg-muted/40 p-3 text-xs whitespace-pre-wrap font-mono">{String(render.text)}</pre>;
  }

  return <JsonViewer value={output?.data ?? output ?? null} className="max-h-80" />;
}

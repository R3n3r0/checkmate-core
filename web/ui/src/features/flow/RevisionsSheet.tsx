// Versioni salvate di un workflow: ogni salvataggio ne crea una sul server.
// Si guarda una versione (nome, nodi, parametri) e la si ripristina: il
// ripristino crea una versione nuova uguale a quella scelta, quindi non si
// perde nulla.

import { useState } from "react";
import { History, Loader2, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useApiMutation, useApiQuery } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { Workflow, WorkflowRevision } from "@/api/types";
import { formatDate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import { tr, useT } from "@/lib/i18n";

export function RevisionsSheet({
  wfId,
  open,
  readOnly,
  dirty,
  onClose,
  onRestored,
}: {
  wfId: number | null;
  open: boolean;
  readOnly?: string;
  /** Il canvas ha modifiche non salvate: il ripristino le sostituisce. */
  dirty: boolean;
  onClose: () => void;
  onRestored: (wf: Workflow) => void;
}) {
  const t = useT();
  const list = useApiQuery(["workflow", wfId, "revisions"], () => ep.listRevisions(wfId!), { enabled: open && wfId != null });
  const [sel, setSel] = useState<number | null>(null);
  const [confirm, setConfirm] = useState<WorkflowRevision | null>(null);
  const current = list.data?.[0]?.version;
  const shown = sel ?? current ?? null;
  const detail = useApiQuery(["workflow", wfId, "revision", shown], () => ep.getRevision(wfId!, shown!), { enabled: open && wfId != null && shown != null });
  const restore = useApiMutation((v: number) => ep.restoreRevision(wfId!, v), {
    invalidate: ["workflows", "workflow"],
    success: (w) => tr("rev.restored", { name: w.name }),
  });

  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent side="right" className="w-[92vw] overflow-y-auto sm:max-w-lg">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2">
            <History className="size-4" /> {t("rev.title")}
          </SheetTitle>
          <SheetDescription>{t("rev.subtitle")}</SheetDescription>
        </SheetHeader>
        <div className="space-y-4 px-4 pb-4">
          {list.error ? (
            <ErrorState error={list.error} onRetry={() => list.refetch()} />
          ) : !list.data ? (
            <RowsSkeleton rows={3} />
          ) : !list.data.length ? (
            <EmptyState title={t("rev.none")} icon={History}>
              {t("rev.noneHint")}
            </EmptyState>
          ) : (
            <ul className="divide-y rounded-lg border">
              {list.data.map((r) => (
                <li key={r.version}>
                  <button
                    type="button"
                    onClick={() => setSel(r.version)}
                    className={cn(
                      "flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
                      shown === r.version && "bg-accent/60",
                    )}
                    aria-pressed={shown === r.version}
                  >
                    <span className="w-10 shrink-0 font-mono text-xs">v{r.version}</span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm">{r.name}</span>
                      <span className="block text-[11px] text-muted-foreground" title={formatDate(r.created_at)}>
                        {timeAgo(r.created_at)}
                        {r.actor && t("rev.byActor", { actor: r.actor })} · {t("rev.nodesN", { n: r.node_count })}
                      </span>
                    </span>
                    {r.version === current && <span className="shrink-0 rounded border px-1 text-[10px] text-muted-foreground">{t("rev.current")}</span>}
                  </button>
                </li>
              ))}
            </ul>
          )}

          {shown != null && (
            <div className="space-y-2 rounded-lg border p-3">
              {detail.error ? (
                <ErrorState error={detail.error} />
              ) : !detail.data ? (
                <RowsSkeleton rows={2} />
              ) : (
                <>
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="truncate text-sm font-medium">
                      v{detail.data.version} · {detail.data.workflow.name}
                    </h4>
                    {shown !== current && !readOnly && (
                      <Button size="sm" variant="outline" disabled={restore.isPending} onClick={() => setConfirm(list.data?.find((r) => r.version === shown) ?? null)}>
                        {restore.isPending ? <Loader2 className="animate-spin" /> : <RotateCcw />} {t("rev.restore")}
                      </Button>
                    )}
                  </div>
                  <div className="text-xs">
                    <div className="mb-1 font-medium">{t("rev.params")}</div>
                    {detail.data.workflow.params.length ? (
                      <div className="flex flex-wrap gap-1">
                        {detail.data.workflow.params.map((p) => (
                          <code key={p.name} className="rounded bg-muted px-1 text-[11px]">
                            {p.name}
                            {p.required && "*"}
                          </code>
                        ))}
                      </div>
                    ) : (
                      <span className="text-muted-foreground">{t("rev.noneLower")}</span>
                    )}
                  </div>
                  <div className="text-xs">
                    <div className="mb-1 font-medium">
                      {t("rev.nodesEdges", { nodes: detail.data.workflow.nodes.length, edges: detail.data.workflow.edges.length })}
                    </div>
                    <ul className="space-y-0.5">
                      {detail.data.workflow.nodes.map((n) => (
                        <li key={n.key} className="flex gap-2">
                          <span className="truncate">{n.name}</span>
                          <span className="ml-auto shrink-0 font-mono text-[11px] text-muted-foreground">{n.plugin_id}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </>
              )}
            </div>
          )}
        </div>

        <Dialog open={!!confirm} onOpenChange={(o) => !o && setConfirm(null)}>
          <DialogContent className="sm:max-w-sm">
            <DialogHeader>
              <DialogTitle>{t("rev.confirmTitle", { v: confirm?.version ?? "" })}</DialogTitle>
              <DialogDescription>
                {t("rev.confirmDesc")}
                {dirty && t("rev.confirmDirty")}
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="ghost" onClick={() => setConfirm(null)}>
                {t("common.cancel")}
              </Button>
              <Button
                onClick={() => {
                  const v = confirm?.version;
                  setConfirm(null);
                  if (v == null) return;
                  restore.mutate(v, {
                    onSuccess: (wf) => {
                      setSel(null);
                      onRestored(wf);
                    },
                  });
                }}
              >
                <RotateCcw /> {t("rev.restore")}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </SheetContent>
    </Sheet>
  );
}

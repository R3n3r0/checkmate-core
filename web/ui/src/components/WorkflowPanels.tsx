// Pannelli di un workflow condivisi fra l'elenco e l'editor: trigger cron,
// storico delle esecuzioni (con ripresa) e dettaglio di un'esecuzione.

import { useState } from "react";
import { useNavigate } from "react-router";
import { CalendarClock, GitCompare, History, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useApiMutation, usePermissions, useRuns, useTriggers, useWorkflow } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { RunSummary } from "@/api/types";
import { orderPair } from "@/lib/runs";
import { errorText } from "@/lib/format";
import { tr, useT } from "@/lib/i18n";
import { TriggerForm } from "@/components/workflow-panels/trigger-form";
import { TriggerList } from "@/components/workflow-panels/trigger-list";
import { RunRow } from "@/components/workflow-panels/run-row";

// Riesportati per conservare i simboli pubblici storici di questo modulo.
export { useResume } from "@/components/workflow-panels/use-resume";
export { RunDialog } from "@/components/workflow-panels/run-dialog";
import { useResume } from "@/components/workflow-panels/use-resume";

export function TriggersPanel({ wfId }: { wfId: number }) {
  const t = useT();
  const q = useTriggers(wfId);
  const wf = useWorkflow(wfId);
  const defs = wf.data?.params ?? [];
  const del = useApiMutation((id: number) => ep.deleteTrigger(id), { invalidate: ["triggers"], success: tr("wf.triggerDeleted") });
  const { write } = usePermissions();
  return (
    <div className="space-y-4">
      <TriggerForm wfId={wfId} defs={defs} write={write} />
      {q.error ? (
        <ErrorState error={q.error} />
      ) : !q.data ? (
        <RowsSkeleton rows={2} />
      ) : !q.data.length ? (
        <EmptyState title={t("wf.noTrigger")} icon={CalendarClock}>
          {t("wf.noTriggerHint")}
        </EmptyState>
      ) : (
        <TriggerList triggers={q.data} write={write} onDelete={(id) => del.mutate(id)} />
      )}
    </div>
  );
}

/** Run per pagina dello storico; «Carica altri» chiede i successivi. */
const RUNS_PAGE = 50;

export function HistoryPanel({ wfId }: { wfId: number }) {
  const t = useT();
  const q = useRuns(wfId);
  const nav = useNavigate();
  const { write } = usePermissions();
  const { resume, resuming } = useResume();
  // Pagine oltre la prima, chieste con «Carica altri».
  const [extra, setExtra] = useState<RunSummary[]>([]);
  const [more, setMore] = useState<"idle" | "loading" | "end">("idle");
  const [sel, setSel] = useState<number[]>([]);
  if (q.error) return <ErrorState error={q.error} />;
  if (!q.data) return <RowsSkeleton rows={4} />;
  if (!q.data.length) return <EmptyState title={t("wf.noRuns")} icon={History} />;
  const visti = new Set(q.data.map((r) => r.id));
  const all = [...q.data, ...extra.filter((r) => !visti.has(r.id))];
  const toggle = (id: number) => setSel((x) => (x.includes(id) ? x.filter((y) => y !== id) : [...x.slice(-1), id]));
  const pair = sel.length === 2 ? orderPair(sel[0], sel[1]) : null;
  const loadMore = async () => {
    setMore("loading");
    try {
      const page = await ep.listRuns(wfId, { limit: RUNS_PAGE, before: all[all.length - 1].id });
      setExtra((x) => [...x, ...page]);
      setMore(page.length < RUNS_PAGE ? "end" : "idle");
    } catch (e) {
      toast.error(errorText(e));
      setMore("idle");
    }
  };
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-2 py-1.5 text-xs">
        <span className="flex-1 text-muted-foreground">
          {sel.length === 0 ? t("wf.compareHint0") : sel.length === 1 ? t("wf.compareHint1") : t("wf.comparePair", { base: pair!.base, target: pair!.target })}
        </span>
        <Button size="sm" variant={pair ? "default" : "outline"} className="h-7 px-2 text-xs" disabled={!pair} onClick={() => pair && nav(`/runs/compare?base=${pair.base}&target=${pair.target}`)}>
          <GitCompare /> {t("wf.compare")}
        </Button>
      </div>
      <ul className="divide-y rounded-lg border">
        {all.map((r) => (
          <RunRow
            key={r.id}
            r={r}
            selected={sel.includes(r.id)}
            write={write}
            resuming={resuming}
            onToggle={toggle}
            onResume={async (id) => {
              const nuovo = await resume(id);
              if (nuovo) nav(`/runs/${nuovo.id}`);
            }}
          />
        ))}
      </ul>
      {more !== "end" && q.data.length >= 200 ? (
        <Button variant="outline" size="sm" className="w-full" disabled={more === "loading"} onClick={() => void loadMore()}>
          {more === "loading" && <Loader2 className="animate-spin" />} {t("wf.loadMore")}
        </Button>
      ) : null}
    </div>
  );
}

/** Pannello laterale con trigger e storico di un workflow. */
export function WorkflowSheet({
  wf,
  tab,
  onTab,
  onClose,
}: {
  wf: { id: number; name: string } | null;
  tab: string;
  onTab: (t: string) => void;
  onClose: () => void;
}) {
  const t = useT();
  return (
    <Sheet open={!!wf} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{wf?.name}</SheetTitle>
          <SheetDescription>{t("wf.sheetDesc", { id: wf?.id ?? "" })}</SheetDescription>
        </SheetHeader>
        {wf && (
          <Tabs value={tab} onValueChange={onTab} className="px-4 pb-4">
            <TabsList>
              <TabsTrigger value="triggers">{t("wf.tabTriggers")}</TabsTrigger>
              <TabsTrigger value="runs">{t("wf.tabHistory")}</TabsTrigger>
            </TabsList>
            <TabsContent value="triggers" className="mt-3">
              <TriggersPanel wfId={wf.id} />
            </TabsContent>
            <TabsContent value="runs" className="mt-3">
              <HistoryPanel wfId={wf.id} />
            </TabsContent>
          </Tabs>
        )}
      </SheetContent>
    </Sheet>
  );
}

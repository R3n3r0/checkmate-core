// Pannello destro dell'editor quando nessun nodo è selezionato: riepilogo del
// workflow (stato, dimensioni, ultima esecuzione, trigger, finding aperti) con
// le azioni rapide, e in fondo i suggerimenti d'uso.

import { CalendarClock, History, Loader2, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { WorkflowParam } from "@/api/types";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";
import { ParamsSection } from "./workflow-summary/params-section";
import { LastRunSection } from "./workflow-summary/last-run-section";
import { ScheduleSection } from "./workflow-summary/schedule-section";
import { FindingsSection } from "./workflow-summary/findings-section";
import { UsageHints } from "./workflow-summary/usage-hints";

export function WorkflowSummary({
  wfId,
  name,
  enabled,
  nodes,
  links,
  readOnly,
  running,
  canRun,
  onRun,
  params,
  onEditParams,
  onSchedule,
  onHistory,
  onOpenRun,
}: {
  wfId: number | null;
  name: string;
  enabled: boolean;
  nodes: number;
  links: number;
  readOnly?: string;
  running: boolean;
  canRun: boolean;
  onRun: () => void;
  params: WorkflowParam[];
  onEditParams: () => void;
  onSchedule: () => void;
  onHistory: () => void;
  onOpenRun: (runId: number) => void;
}) {
  const t = useT();
  const saved = wfId != null;

  return (
    <div className="space-y-5 p-4 text-xs">
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <h3 className="min-w-0 flex-1 truncate text-sm font-semibold">{name.trim() || t("fs.unnamedFlow")}</h3>
          {saved && (
            <span
              className={cn(
                "inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px]",
                enabled ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-500" : "bg-muted text-muted-foreground",
              )}
            >
              <span className={cn("size-1.5 rounded-full", enabled ? "bg-emerald-500" : "bg-muted-foreground")} />
              {enabled ? t("fs.enabled") : t("fs.disabled")}
            </span>
          )}
        </div>
        <p className="text-muted-foreground">
          {nodes === 1 ? t("fs.node1", { n: nodes }) : t("fs.nodeN", { n: nodes })} · {links === 1 ? t("fs.link1", { n: links }) : t("fs.linkN", { n: links })}
          {!saved && t("fs.notSaved")}
        </p>
      </div>

      <div className="grid grid-cols-3 gap-2">
        <Button size="sm" onClick={onRun} disabled={!canRun || running || !!readOnly} title={readOnly}>
          {running ? <Loader2 className="animate-spin" /> : <Play />} {t("fs.run")}
        </Button>
        <Button size="sm" variant="outline" onClick={onSchedule} disabled={!saved} title={saved ? t("fs.scheduleTip") : t("fs.scheduleTipSave")}>
          <CalendarClock /> {t("fs.schedule")}
        </Button>
        <Button size="sm" variant="outline" onClick={onHistory} disabled={!saved} title={saved ? t("fs.historyTip") : t("fs.historyTipSave")}>
          <History /> {t("fs.history")}
        </Button>
      </div>

      <ParamsSection params={params} readOnly={readOnly} onEditParams={onEditParams} />
      <LastRunSection wfId={wfId} onOpenRun={onOpenRun} />
      <ScheduleSection wfId={wfId} enabled={enabled} />
      <FindingsSection wfId={wfId} />
      <UsageHints />
    </div>
  );
}

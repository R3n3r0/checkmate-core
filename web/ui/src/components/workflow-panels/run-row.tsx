// Riga dello storico di un'esecuzione: stato, metadati, riepilogo dei finding,
// selezione per il confronto e ripresa dei run falliti.

import { Link } from "react-router";
import { Archive, CalendarClock, Hand, Loader2, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { RunStatusBadge } from "@/components/badges";
import { DigestEvents, DigestStrip } from "@/components/RunDigestView";
import type { RunSummary } from "@/api/types";
import { isConcluded } from "@/lib/runs";
import { formatDuration } from "@/features/flow/nodeview";
import { cn } from "@/lib/utils";
import { formatParams } from "@/lib/params";
import { formatDate, timeAgo } from "@/lib/format";
import { useT } from "@/lib/i18n";

export function RunRow({
  r,
  selected,
  write,
  resuming,
  onToggle,
  onResume,
}: {
  r: RunSummary;
  selected: boolean;
  write: boolean;
  resuming: number | null;
  onToggle: (id: number) => void;
  onResume: (id: number) => void;
}) {
  const t = useT();
  const durata = r.summary?.duration_ms ?? (r.finished_at ? new Date(r.finished_at).getTime() - new Date(r.started_at).getTime() : undefined);
  const comparabile = isConcluded(r.status) && !r.output_pruned;
  return (
    <li className={cn("flex items-start gap-2 px-2 py-2 hover:bg-accent/50", selected && "bg-primary/5")}>
      <Checkbox
        className="mt-1"
        checked={selected}
        disabled={!comparabile}
        onCheckedChange={() => onToggle(r.id)}
        aria-label={t("wf.selectRunCompare", { id: r.id })}
        title={comparabile ? t("wf.selectForCompare") : r.output_pruned ? t("wf.prunedNoCompare") : t("wf.onlyConcludedCompare")}
      />
      <Link to={`/runs/${r.id}`} className="min-w-0 flex-1 space-y-1" title={t("wf.openRunResult")}>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <RunStatusBadge status={r.status} />
          <span className="font-mono text-xs text-muted-foreground">#{r.id}</span>
          <span className="text-xs" title={formatDate(r.started_at)}>
            {timeAgo(r.started_at)}
          </span>
          {durata !== undefined && durata >= 0 && <span className="text-xs text-muted-foreground">{formatDuration(durata)}</span>}
          <span className="inline-flex items-center gap-0.5 text-[11px] text-muted-foreground" title={r.trigger_id != null ? t("wf.fromTrigger", { id: r.trigger_id }) : t("wf.byHand")}>
            {r.trigger_id != null ? (
              <>
                <CalendarClock className="size-3" />#{r.trigger_id}
              </>
            ) : (
              <>
                <Hand className="size-3" /> {t("wf.handLabel")}
              </>
            )}
          </span>
          {r.resumed_from != null && (
            <span className="inline-flex items-center gap-0.5 font-mono text-[11px] text-muted-foreground" title={t("wf.resumeOf", { id: r.resumed_from })}>
              <RotateCcw className="size-3" />#{r.resumed_from}
            </span>
          )}
          {r.output_pruned && (
            <span className="inline-flex items-center gap-0.5 text-[11px] text-muted-foreground" title={t("wf.prunedTip")}>
              <Archive className="size-3" /> {t("wf.archived")}
            </span>
          )}
        </div>
        {r.params && <div className="truncate font-mono text-[11px] text-muted-foreground">{formatParams(r.params)}</div>}
        {r.error && <div className="truncate text-xs text-sev-critical" title={r.error}>{r.error}</div>}
        {r.summary && (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs tabular-nums">{t("wf.findingsN", { n: r.summary.findings })}</span>
            <DigestStrip d={r.summary} />
            <DigestEvents d={r.summary} />
          </div>
        )}
      </Link>
      {write && r.status === "FAILED" && !r.output_pruned && (
        <Button
          variant="ghost"
          size="sm"
          className="h-7 px-2 text-xs"
          disabled={resuming != null}
          title={t("wf.resumeTip")}
          onClick={() => onResume(r.id)}
        >
          {resuming === r.id ? <Loader2 className="animate-spin" /> : <RotateCcw />} {t("wf.resume")}
        </Button>
      )}
    </li>
  );
}

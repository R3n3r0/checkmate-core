// La riga di metadati dell'esecuzione: stato, inizio, durata, origine
// (trigger o a mano), ripresa, ingaggio e bersaglio.

import { Link } from "react-router";
import { CalendarClock, Crosshair, Hand } from "lucide-react";
import { RunStatusBadge } from "@/components/badges";
import type { Engagement, RunResponse } from "@/api/types";
import { formatDate, timeAgo } from "@/lib/format";
import { formatParams } from "@/lib/params";
import { formatDuration } from "@/features/flow/nodeview";
import { useT } from "@/lib/i18n";

export function RunMeta({ run: r, durata, ingaggio, ingaggioStale }: { run: RunResponse; durata?: number; ingaggio?: Engagement; ingaggioStale: boolean }) {
  const t = useT();
  return (
    <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
      <RunStatusBadge status={r.status} />
      <span title={formatDate(r.started_at)}>{formatDate(r.started_at)} <span className="text-muted-foreground">({timeAgo(r.started_at)})</span></span>
      {durata !== undefined && durata >= 0 && <span className="text-muted-foreground">{t("run.durationLabel")} {formatDuration(durata)}</span>}
      <span className="inline-flex items-center gap-1 text-muted-foreground">
        {r.trigger_id != null ? (
          <>
            <CalendarClock className="size-3.5" /> {t("run.trigger", { id: r.trigger_id })}
          </>
        ) : (
          <>
            <Hand className="size-3.5" /> {t("run.manual")}
          </>
        )}
      </span>
      {r.resumed_from != null && (
        <Link to={`/runs/${r.resumed_from}`} className="text-muted-foreground hover:underline">
          {t("run.resumedOf", { id: r.resumed_from })}
        </Link>
      )}
      {r.ingaggio_id != null && r.ingaggio_id > 0 && (
        <Link
          to="/engagements"
          className="inline-flex items-center gap-1 text-muted-foreground hover:underline"
          title={ingaggioStale ? t("run.engStaleTip") : t("run.engTip")}
        >
          <Crosshair className="size-3.5" />
          {ingaggio ? t("run.engName", { name: ingaggio.nome }) : t("run.engNum", { id: r.ingaggio_id })}
          {ingaggioStale && <span className="text-amber-600 dark:text-amber-500">{t("run.engChangedAfterLaunch")}</span>}
        </Link>
      )}
      {r.params && (
        <span className="min-w-0 truncate">
          <span className="text-muted-foreground">{t("run.targetLabel")} </span>
          <code className="text-xs">{formatParams(r.params)}</code>
        </span>
      )}
    </div>
  );
}

// Sezione "Ultima esecuzione" del riepilogo workflow: ultimo run come bottone cliccabile.

import { ChevronRight } from "lucide-react";
import { RunStatusBadge } from "@/components/badges";
import { useRuns } from "@/hooks/api";
import { formatDate, timeAgo } from "@/lib/format";
import { formatParams } from "@/lib/params";
import { formatDuration } from "../nodeview";
import { Section } from "./section";
import { useT } from "@/lib/i18n";

export function LastRunSection({ wfId, onOpenRun }: { wfId: number | null; onOpenRun: (runId: number) => void }) {
  const t = useT();
  const runs = useRuns(wfId);
  const last = runs.data?.[0];
  const dur = last?.finished_at ? Date.parse(last.finished_at) - Date.parse(last.started_at) : undefined;
  const saved = wfId != null;

  return (
    <Section title={t("fs.lastRunTitle")}>
      {!saved ? (
        <p className="text-muted-foreground">{t("fs.noneNotSaved")}</p>
      ) : runs.isLoading ? (
        <p className="text-muted-foreground">{t("common.loading")}</p>
      ) : !last ? (
        <p className="text-muted-foreground">{t("fs.neverRun")}</p>
      ) : (
        <button
          type="button"
          onClick={() => onOpenRun(last.id)}
          className="flex w-full items-center gap-2 rounded-md border px-2 py-1.5 text-left hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
          aria-label={t("fs.openRunAria", { id: last.id })}
        >
          <RunStatusBadge status={last.status} />
          <span className="min-w-0 flex-1 truncate">
            <span className="font-mono text-muted-foreground">#{last.id}</span> · <span title={formatDate(last.started_at)}>{timeAgo(last.started_at)}</span>
            {dur !== undefined && dur >= 0 && <span className="text-muted-foreground"> · {formatDuration(dur)}</span>}
            {last.params && <span className="block truncate font-mono text-[11px] text-muted-foreground">{formatParams(last.params)}</span>}
          </span>
          <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />
        </button>
      )}
    </Section>
  );
}

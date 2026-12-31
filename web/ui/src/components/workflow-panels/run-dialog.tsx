// Dettaglio di un'esecuzione in un dialog, con auto-refresh dei run in corso,
// link al risultato completo e ripresa dei run falliti.

import { Link } from "react-router";
import { ExternalLink } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { RunStatusBadge } from "@/components/badges";
import { ErrorState, RowsSkeleton } from "@/components/states";
import { RunResults } from "@/components/RunResults";
import { useApiQuery, usePermissions, usePlugins, useWorkflow } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { RunResponse } from "@/api/types";
import { formatDate } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { useResume } from "@/components/workflow-panels/use-resume";

export function RunDialog({
  wfId,
  runId,
  initial,
  onClose,
  onOpen,
}: {
  wfId: number;
  runId: number | null;
  initial?: RunResponse | null;
  onClose: () => void;
  /** Mostra un altro run (quello nato dalla ripresa). */
  onOpen: (run: RunResponse) => void;
}) {
  const t = useT();
  // Un run in corso si aggiorna da solo: il server salva i nodi conclusi man mano.
  const q = useApiQuery(["run", runId], () => ep.getRun(runId!), {
    enabled: runId != null && !initial,
    // In attesa di approvazione può restare per ore: basta un controllo ogni tanto.
    refetchInterval: (x) =>
      x.state.data?.status === "RUNNING" || x.state.data?.status === "PENDING" ? 2000 : x.state.data?.status === "WAITING" ? 10_000 : false,
  });
  const wf = useWorkflow(wfId);
  const plugins = usePlugins();
  const { write } = usePermissions();
  const { resume, resuming } = useResume();
  const run = initial ?? q.data;
  return (
    <Dialog open={runId != null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {t("wf.runN", { id: runId ?? "" })} {run && <RunStatusBadge status={run.status} />}
            {runId != null && (
              <Button variant="outline" size="sm" className="ml-auto h-7 px-2 text-xs" asChild>
                <Link to={`/runs/${runId}`}>
                  <ExternalLink /> {t("wf.fullResult")}
                </Link>
              </Button>
            )}
          </DialogTitle>
          <DialogDescription>{run ? formatDate(run.started_at) : " "}</DialogDescription>
        </DialogHeader>
        {q.error && <ErrorState error={q.error} />}
        {!run && !q.error && <RowsSkeleton rows={3} />}
        {run && (
          <RunResults
            run={run}
            nodes={wf.data?.nodes ?? []}
            plugins={plugins.data ?? []}
            resuming={resuming === run.id}
            onResume={
              write
                ? async () => {
                    const nuovo = await resume(run.id);
                    if (nuovo) onOpen(nuovo);
                  }
                : undefined
            }
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

// Le azioni dell'intestazione dell'esecuzione: torna al workflow, confronta
// con il run precedente e, su un run fallito, riprendi.

import { Link, useNavigate } from "react-router";
import { ArrowLeft, GitCompare, Loader2, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useResume } from "@/components/WorkflowPanels";
import type { RunResponse, RunSummary } from "@/api/types";
import { formatParams } from "@/lib/params";
import { useT } from "@/lib/i18n";

export function RunActions({ run: r, prev, write, pruned }: { run: RunResponse; prev?: RunSummary; write: boolean; pruned?: boolean }) {
  const t = useT();
  const nav = useNavigate();
  const { resume, resuming } = useResume();
  return (
    <>
      <Button variant="outline" size="sm" asChild>
        <Link to={`/workflows/${r.workflow_id}`}>
          <ArrowLeft /> {t("run.act.workflow")}
        </Link>
      </Button>
      {prev && (
        <Button variant="outline" size="sm" asChild title={t("run.act.compareTip", { id: prev.id, same: prev.params && formatParams(prev.params) === formatParams(r.params) ? t("run.act.sameTarget") : "" })}>
          <Link to={`/runs/compare?base=${prev.id}&target=${r.id}`}>
            <GitCompare /> {t("run.act.comparePrev")}
          </Link>
        </Button>
      )}
      {write && r.status === "FAILED" && !pruned && (
        <Button
          size="sm"
          disabled={resuming != null}
          onClick={async () => {
            const nuovo = await resume(r.id);
            if (nuovo) nav(`/runs/${nuovo.id}`);
          }}
        >
          {resuming === r.id ? <Loader2 className="animate-spin" /> : <RotateCcw />} {t("run.act.resume")}
        </Button>
      )}
    </>
  );
}

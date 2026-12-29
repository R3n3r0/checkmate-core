// Le azioni dell'intestazione dell'esecuzione: torna al workflow, confronta
// con il run precedente e, su un run fallito, riprendi.

import { Link, useNavigate } from "react-router";
import { ArrowLeft, GitCompare, Loader2, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useResume } from "@/components/WorkflowPanels";
import type { RunResponse, RunSummary } from "@/api/types";
import { formatParams } from "@/lib/params";

export function RunActions({ run: r, prev, write, pruned }: { run: RunResponse; prev?: RunSummary; write: boolean; pruned?: boolean }) {
  const nav = useNavigate();
  const { resume, resuming } = useResume();
  return (
    <>
      <Button variant="outline" size="sm" asChild>
        <Link to={`/workflows/${r.workflow_id}`}>
          <ArrowLeft /> Workflow
        </Link>
      </Button>
      {prev && (
        <Button variant="outline" size="sm" asChild title={`Confronta con l'esecuzione #${prev.id}${prev.params && formatParams(prev.params) === formatParams(r.params) ? " (stesso bersaglio)" : ""}`}>
          <Link to={`/runs/compare?base=${prev.id}&target=${r.id}`}>
            <GitCompare /> Confronta con il precedente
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
          {resuming === r.id ? <Loader2 className="animate-spin" /> : <RotateCcw />} Riprendi
        </Button>
      )}
    </>
  );
}

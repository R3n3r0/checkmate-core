// La card con la tabella dei workflow e i suoi stati (errore, caricamento,
// vuoto). Ogni riga è una WorkflowRow.

import { toast } from "sonner";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import type { WorkflowSummary } from "@/api/types";
import { downloadExport } from "@/lib/playbook";
import { errorText } from "@/lib/format";
import { WorkflowRow } from "./workflow-row";

export function WorkflowTable({
  data,
  error,
  onRetry,
  teams,
  running,
  togglePending,
  canWrite,
  readOnly,
  onToggle,
  onRun,
  onOpen,
  onDetail,
  onDelete,
}: {
  data: WorkflowSummary[] | undefined;
  error: unknown;
  onRetry: () => void;
  teams: string[] | null;
  running: number | null;
  togglePending: boolean;
  canWrite: boolean;
  readOnly?: string;
  onToggle: (id: number, enabled: boolean) => void;
  onRun: (w: WorkflowSummary) => void;
  onOpen: (w: WorkflowSummary) => void;
  onDetail: (w: WorkflowSummary, tab: string) => void;
  onDelete: (w: WorkflowSummary) => void;
}) {
  return (
    <Card className="gap-0 overflow-hidden p-0">
      {error ? (
        <ErrorState error={error} onRetry={onRetry} className="m-3" />
      ) : !data ? (
        <div className="p-3">
          <RowsSkeleton />
        </div>
      ) : !data.length ? (
        <EmptyState title="Nessun workflow" className="m-3">
          Crea il primo dal pulsante «Nuovo workflow».
        </EmptyState>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-16 pl-4">Attivo</TableHead>
              <TableHead>Nome</TableHead>
              <TableHead className="hidden sm:table-cell">Nodi</TableHead>
              <TableHead className="hidden md:table-cell">Aggiornato</TableHead>
              <TableHead className="w-40 pr-4" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.map((w) => (
              <WorkflowRow
                key={w.id}
                w={w}
                teams={teams}
                running={running === w.id}
                togglePending={togglePending}
                canWrite={canWrite}
                readOnly={readOnly}
                onToggle={(c) => onToggle(w.id, c)}
                onRun={() => onRun(w)}
                onOpen={() => onOpen(w)}
                onTriggers={() => onDetail(w, "triggers")}
                onRuns={() => onDetail(w, "runs")}
                onExport={() => void downloadExport(w.id, w.name).catch((e) => toast.error(`Esportazione fallita: ${errorText(e)}`))}
                onDelete={() => onDelete(w)}
              />
            ))}
          </TableBody>
        </Table>
      )}
    </Card>
  );
}

// Elenco dei workflow: abilitazione, esecuzione immediata (anche sugli
// asset), trigger cron, storico delle esecuzioni, export e import dei
// playbook.

import { useState } from "react";
import { useNavigate } from "react-router";
import { PageHeader } from "@/components/layout/AppShell";
import { WorkflowSheet } from "@/components/WorkflowPanels";
import { usePermissions, useWorkflows } from "@/hooks/api";
import { denyReasonKey } from "@/lib/permissions";
import { useT } from "@/lib/i18n";
import type { WorkflowSummary } from "@/api/types";
import { RunParamsDialog } from "@/components/ParamsForm";
import { useMyTeams } from "@/components/TeamField";
import { useWorkflowActions } from "./workflows/use-workflow-actions";
import { HeaderActions } from "./workflows/header-actions";
import { ImportError } from "./workflows/import-error";
import { WorkflowTable } from "./workflows/workflow-table";
import { DeleteDialog } from "./workflows/delete-dialog";

export default function Workflows() {
  const t = useT();
  const q = useWorkflows();
  const nav = useNavigate();
  const [detail, setDetail] = useState<{ wf: WorkflowSummary; tab: string } | null>(null);
  const [confirmDel, setConfirmDel] = useState<WorkflowSummary | null>(null);
  const perms = usePermissions();
  const teams = useMyTeams();
  const readOnlyKey = denyReasonKey(perms, "write");
  const readOnly = readOnlyKey ? t(readOnlyKey) : undefined;
  const a = useWorkflowActions((w) => setDetail({ wf: w, tab: "runs" }));

  return (
    <>
      <PageHeader
        title={t("nav.workflows")}
        description={t("wf.subtitle")}
        actions={perms.write && <HeaderActions fileRef={a.fileRef} importing={a.importing} onImport={(f) => void a.importFile(f)} />}
      />
      {a.importError && <ImportError message={a.importError} onDismiss={() => a.setImportError(null)} />}
      <WorkflowTable
        data={q.data}
        error={q.error}
        onRetry={() => q.refetch()}
        teams={teams}
        running={a.running}
        togglePending={a.toggle.isPending}
        canWrite={perms.write}
        readOnly={readOnly}
        onToggle={(id, enabled) => a.toggle.mutate({ id, enabled })}
        onRun={(w) => void a.runNow(w)}
        onOpen={(w) => nav(`/workflows/${w.id}`)}
        onDetail={(w, tab) => setDetail({ wf: w, tab })}
        onDelete={setConfirmDel}
      />

      <WorkflowSheet
        wf={detail ? { id: detail.wf.id, name: detail.wf.name } : null}
        tab={detail?.tab ?? "triggers"}
        onTab={(t) => detail && setDetail({ ...detail, tab: t })}
        onClose={() => setDetail(null)}
      />

      {a.ask && (
        <RunParamsDialog
          key={`${a.ask.w.id}-${a.ask.error ?? ""}`}
          open
          name={a.ask.w.name}
          defs={a.ask.wf.params}
          initial={a.ask.initial}
          initialAssets={a.ask.assets}
          error={a.ask.error}
          onCancel={() => a.setAsk(null)}
          onRun={(values) => {
            const { w, wf } = a.ask!;
            a.setAsk(null);
            void a.execute(w, values, wf);
          }}
          onRunAssets={(req) => {
            const { w, wf } = a.ask!;
            a.setAsk(null);
            void a.runOnAssets(w, wf, req);
          }}
        />
      )}

      <DeleteDialog
        wf={confirmDel}
        onClose={() => setConfirmDel(null)}
        onConfirm={() => {
          if (confirmDel) a.del.mutate(confirmDel.id);
          setConfirmDel(null);
        }}
      />
    </>
  );
}

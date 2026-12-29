// Editor dei workflow su React Flow: finestra "Aggiungi nodo" (tipologia, poi
// plugin), nodi con porte tipizzate dal manifest, collegamenti validati per tipo, ispettore con
// il form della config, salvataggio, esecuzione con esito per nodo (anche per
// giro, dentro un ciclo) e layout automatico. «Descrivi» (nl-workflow-builder)
// propone una bozza da una descrizione: va sul canvas solo se la si applica,
// e si salva come ogni altra modifica.
//
// Il grosso vive nei sotto-componenti e negli hook co-locati in
// ./workflow-editor; qui resta solo il caricamento e il montaggio dell'editor.

import { useState } from "react";
import { useParams } from "react-router";
import { ReactFlowProvider } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Loader2 } from "lucide-react";
import { ErrorState } from "@/components/states";
import { usePlugins, useWorkflow } from "@/hooks/api";
import { Editor } from "./workflow-editor/Editor";

export default function WorkflowEditor() {
  const { id: param } = useParams();
  const isNew = param === "new";
  const wfId = isNew ? null : Number(param);
  const plugins = usePlugins();
  const wf = useWorkflow(wfId);
  // L'editor si inizializza una volta per workflow: dopo il primo salvataggio
  // l'URL passa da /new a /:id, ma il canvas resta quello (stessa chiave).
  const [createdId, setCreatedId] = useState<number | null>(null);
  const editorKey = isNew || (wfId != null && wfId === createdId) ? "new" : String(wfId);

  if (!isNew && (Number.isNaN(wfId) || (wfId ?? 0) <= 0)) return <ErrorState error={new Error("ID del workflow non valido")} className="m-6" />;
  if (plugins.error) return <ErrorState error={plugins.error} className="m-6" onRetry={() => plugins.refetch()} />;
  if (wf.error && editorKey !== "new") return <ErrorState error={wf.error} className="m-6" onRetry={() => wf.refetch()} />;
  if (!plugins.data || (editorKey !== "new" && !wf.data)) {
    return (
      <div className="flex h-full items-center justify-center gap-2 text-sm text-muted-foreground">
        <Loader2 className="size-4 animate-spin" /> Caricamento…
      </div>
    );
  }
  return (
    <ReactFlowProvider key={editorKey}>
      <Editor
        wfId={editorKey === "new" ? createdId : wfId}
        initial={editorKey === "new" ? null : (wf.data ?? null)}
        plugins={plugins.data}
        onCreated={setCreatedId}
      />
    </ReactFlowProvider>
  );
}

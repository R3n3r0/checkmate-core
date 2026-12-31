// Tutti i dialog e i pannelli a scomparsa dell'editor: bozza, aggiungi nodo,
// dettaglio plugin, parametri, lancio, versioni, trigger/storico, blocco uscita
// e il pannello laterale su mobile.

import { toast } from "sonner";
import { Loader2, Save } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { RunDialog, WorkflowSheet } from "@/components/WorkflowPanels";
import { ParamsEditorDialog, RunParamsDialog } from "@/components/ParamsForm";
import { AddNodeDialog } from "@/features/flow/AddNodeDialog";
import { DraftDialog } from "@/features/flow/DraftDialog";
import { RevisionsSheet } from "@/features/flow/RevisionsSheet";
import { PluginDetail } from "@/features/plugins/PluginDetail";
import { workflowToFlow } from "@/features/flow/convert";
import { schemaDefaults } from "@/features/schema/schema";
import { useT } from "@/lib/i18n";
import { SidePanel } from "./SidePanel";
import type { EditorState } from "./useEditorState";
import type { EditorView } from "./useEditorView";
import type { GraphActions } from "./useGraphActions";
import type { RunActions } from "./useRunActions";

export function EditorDialogs({ st, view, graph, run }: { st: EditorState; view: EditorView; graph: GraphActions; run: RunActions }) {
  const t = useT();
  const { drafting, setDrafting, plugins, nodes, adding, pending, setAdding, setPending, docsFor, setDocsFor, nodesRef } = st;
  const { editingParams, setEditingParams, params, setParams, readOnly, touch, ask, setAsk, ingaggiAttivi } = st;
  const { revisions, setRevisions, id, dirty, name, setName, setNodes, setEdges, setSel, setEnabled, setTeam, setRuns } = st;
  const { dirtyRef, setDirty, rf, fitOptions, sheet, setSheet, openRun, setOpenRun, qc, mobileSide, setMobileSide, busy } = st;
  const { blocker } = run;
  return (
    <>
      {drafting && <DraftDialog open={drafting} onOpenChange={setDrafting} plugins={plugins} canvasEmpty={!nodes.length} onApply={graph.applyDraft} />}

      <AddNodeDialog
        open={adding || !!pending}
        onOpenChange={(o) => {
          if (!o) {
            setAdding(false);
            setPending(null);
          }
        }}
        plugins={plugins}
        from={pending ? { port: pending.port, nodeName: nodes.find((n) => n.id === pending.nodeId)?.data.name ?? "" } : null}
        onPick={graph.pick}
      />

      <PluginDetail
        pluginId={docsFor?.pluginId ?? null}
        plugins={plugins}
        onClose={() => setDocsFor(null)}
        onUseExample={(p, config) => {
          const target = docsFor && nodesRef.current.find((n) => n.id === docsFor.nodeId);
          setDocsFor(null);
          if (target && target.data.pluginId === p.id) {
            graph.patchNode(target.id, { config: { ...schemaDefaults(p.manifest?.config_schema), ...structuredClone(config) } });
            toast.success(t("ed.configApplied", { name: target.data.name }));
          } else {
            // Esempio di un altro plugin (aperto da un link fra schede): nodo nuovo.
            graph.addNode(p, undefined, undefined, config);
          }
        }}
      />

      {editingParams && (
        <ParamsEditorDialog
          open
          defs={params}
          readOnly={!!readOnly}
          onOpenChange={setEditingParams}
          onSave={(d) => {
            setParams(d);
            touch(false);
          }}
        />
      )}

      {ask && (
        <RunParamsDialog
          key={`${ask.wf.id}-${ask.error ?? ""}`}
          open
          name={ask.wf.name}
          defs={ask.wf.params}
          initial={ask.initial}
          initialAssets={ask.assets}
          error={ask.error}
          onCancel={() => setAsk(null)}
          engagements={ingaggiAttivi}
          wfId={ask.wf.id}
          onRun={(values, ingaggioId) => {
            const wf = ask.wf;
            setAsk(null);
            void run.execute(wf, values, ingaggioId);
          }}
          onRunAssets={(req) => {
            const wf = ask.wf;
            setAsk(null);
            void run.executeOnAssets(wf, req);
          }}
        />
      )}

      <RevisionsSheet
        wfId={id}
        open={revisions}
        readOnly={readOnly}
        dirty={dirty}
        onClose={() => setRevisions(false)}
        onRestored={(wf) => {
          // Il canvas riparte dal workflow ripristinato, come dopo un salvataggio.
          const fresh = workflowToFlow(wf, plugins);
          setNodes(fresh.nodes);
          setEdges(fresh.edges);
          setSel(null);
          setName(wf.name);
          setEnabled(wf.enabled);
          setTeam(wf.team ?? "");
          setParams(wf.params);
          setRuns(new Map());
          dirtyRef.current = false;
          setDirty(false);
          setRevisions(false);
          requestAnimationFrame(() => void rf.fitView({ ...fitOptions, duration: 300 }));
        }}
      />

      <WorkflowSheet wf={sheet && id != null ? { id, name } : null} tab={sheet ?? "triggers"} onTab={(t) => setSheet(t as "triggers" | "runs")} onClose={() => setSheet(null)} />

      {openRun != null && id != null && (
        <RunDialog
          key={openRun}
          wfId={id}
          runId={openRun}
          onClose={() => setOpenRun(null)}
          onOpen={(r) => {
            void qc.invalidateQueries({ predicate: (q) => q.queryKey.includes("runs") });
            setOpenRun(r.id);
          }}
        />
      )}

      <Dialog open={blocker.state === "blocked"} onOpenChange={(o) => !o && blocker.state === "blocked" && blocker.reset()}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("ed.unsavedTitle")}</DialogTitle>
            <DialogDescription>{t("ed.unsavedDesc", { name: name.trim() || t("ed.unnamedFlow") })}</DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2 sm:justify-between">
            <Button variant="ghost" onClick={() => blocker.state === "blocked" && blocker.reset()}>
              {t("ed.stayHere")}
            </Button>
            <div className="flex flex-col-reverse gap-2 sm:flex-row">
              <Button variant="outline" className="text-sev-critical hover:text-sev-critical" onClick={() => blocker.state === "blocked" && blocker.proceed()}>
                {t("ed.leaveWithoutSaving")}
              </Button>
              {!readOnly && nodes.length > 0 && (
                <Button onClick={run.saveAndLeave} disabled={busy === "save"}>
                  {busy === "save" ? <Loader2 className="animate-spin" /> : <Save />} {t("ed.saveAndLeave")}
                </Button>
              )}
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Sheet open={mobileSide} onOpenChange={setMobileSide}>
        <SheetContent side="right" className="w-[88vw] p-0 sm:max-w-sm">
          <SheetTitle className="sr-only">{t("ed.panel")}</SheetTitle>
          <div className="h-full pt-8">
            <SidePanel st={st} view={view} graph={graph} run={run} />
          </div>
        </SheetContent>
      </Sheet>
    </>
  );
}

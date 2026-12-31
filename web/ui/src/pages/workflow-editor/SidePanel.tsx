// Pannello laterale: scheda "Nodo" (ispettore o riepilogo del workflow) e
// scheda "Esecuzione" con l'esito dell'ultimo run.

import { Link } from "react-router";
import { ExternalLink } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { RunResults } from "@/components/RunResults";
import { RunStatusBadge } from "@/components/badges";
import { WorkflowSummary } from "@/features/flow/WorkflowSummary";
import { useT } from "@/lib/i18n";
import { Inspector } from "./Inspector";
import type { EditorState } from "./useEditorState";
import type { EditorView } from "./useEditorView";
import type { GraphActions } from "./useGraphActions";
import type { RunActions } from "./useRunActions";

export function SidePanel({ st, view, graph, run }: { st: EditorState; view: EditorView; graph: GraphActions; run: RunActions }) {
  const t = useT();
  const { panel, setPanel, lastRun, byId, plugins, id, name, enabled, nodes, edges, readOnly, busy, params } = st;
  const selNode = view.selNode;
  return (
    <Tabs value={panel} onValueChange={(v) => setPanel(v as "node" | "run")} className="flex h-full flex-col gap-0">
      <TabsList className="m-3 mb-0 grid w-auto grid-cols-2">
        <TabsTrigger value="node">{t("ed.tabNode")}</TabsTrigger>
        <TabsTrigger value="run">
          {t("ed.tabRun")} {lastRun && <RunStatusBadge status={lastRun.run.status} className="ml-1 px-1 py-0" />}
        </TabsTrigger>
      </TabsList>
      <TabsContent value="node" className="min-h-0 flex-1 overflow-y-auto">
        {selNode ? (
          <Inspector
            node={selNode}
            plugin={byId.get(selNode.data.pluginId)}
            onChange={(p) => graph.patchNode(selNode.id, p)}
            onDelete={() => graph.removeNode(selNode.id)}
            onDocs={() => st.setDocsFor({ pluginId: selNode.data.pluginId, nodeId: selNode.id })}
          />
        ) : (
          <WorkflowSummary
            wfId={id}
            name={name}
            enabled={enabled}
            nodes={nodes.length}
            links={edges.length}
            readOnly={readOnly}
            running={busy === "run"}
            canRun={!busy && nodes.length > 0}
            onRun={run.run}
            params={params}
            onEditParams={() => st.setEditingParams(true)}
            onSchedule={() => st.setSheet("triggers")}
            onHistory={() => st.setSheet("runs")}
            onOpenRun={st.setOpenRun}
          />
        )}
      </TabsContent>
      <TabsContent value="run" className="min-h-0 flex-1 overflow-y-auto p-3">
        {lastRun ? (
          <div className="space-y-2">
            <Button variant="outline" size="sm" className="w-full" asChild>
              <Link to={`/runs/${lastRun.run.id}`}>
                <ExternalLink /> {t("ed.fullRunResult", { id: lastRun.run.id })}
              </Link>
            </Button>
            <RunResults run={lastRun.run} nodes={lastRun.wf.nodes} plugins={plugins} onResume={readOnly ? undefined : run.resume} resuming={busy === "run"} />
          </div>
        ) : (
          <p className="p-1 text-xs text-muted-foreground">{t("ed.runToSee")}</p>
        )}
      </TabsContent>
    </Tabs>
  );
}

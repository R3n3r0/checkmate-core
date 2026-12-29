// Il canvas React Flow (sfondo, controlli, minimappa, pulsante Aggiungi e
// stato vuoto) con accanto il pannello laterale su schermi larghi.

import { Background, BackgroundVariant, ControlButton, Controls, MiniMap, NodeChangeset, Panel, ReactFlow } from "@xyflow/react";
import { Map as MapIcon, Plus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { PARAMS_NODE_ID } from "@/features/flow/layout";
import type { Edge } from "@xyflow/react";
import type { PluginNode } from "@/features/flow/convert";
import { GRID, minimapColor, minimapStroke, nodeTypes, type FlowNode } from "./helpers";
import { SidePanel } from "./SidePanel";
import type { EditorState } from "./useEditorState";
import type { EditorView } from "./useEditorView";
import type { GraphActions } from "./useGraphActions";
import type { RunActions } from "./useRunActions";

export function Canvas({ st, view, graph, run }: { st: EditorState; view: EditorView; graph: GraphActions; run: RunActions }) {
  const { canvasRef, nodes, mode, theme, minimap, sel, setSel, setParamsBox, onNodesChange, onEdgesChange, touch } = st;
  const { viewNodes, viewEdges } = view;
  return (
    <div className="flex min-h-0 flex-1">
      <div ref={canvasRef} className="relative min-w-0 flex-1">
        <ErrorBoundary title="Qualcosa è andato storto nel disegnare il canvas">
          <ReactFlow<FlowNode, Edge>
            nodes={viewNodes}
            edges={viewEdges}
            nodeTypes={nodeTypes}
            onNodesChange={(c) => {
              // Le modifiche al nodo Parametri (spostamento, misura) restano
              // nella vista; le altre vanno allo stato del canvas.
              const pc = c.getForNode(PARAMS_NODE_ID).filter((x) => x.type !== "remove");
              if (pc.length) {
                setParamsBox((box) => {
                  const [n] = new NodeChangeset<FlowNode>(pc).applyTo([{ id: PARAMS_NODE_ID, type: "params", data: { params: [], used: [] }, ...box }]);
                  return n ? { position: n.position, measured: n.measured } : box;
                });
              }
              c.removeForElement(PARAMS_NODE_ID);
              if (c.isEmpty()) return;
              onNodesChange(c as unknown as NodeChangeset<PluginNode>);
              const all = c.toArray();
              if (all.some((x) => x.type === "remove")) touch();
              else if (all.some((x) => x.type === "position" && !x.dragging)) touch(false);
            }}
            onEdgesChange={(c) => {
              onEdgesChange(c);
              if (c.getByType("remove").length) touch();
            }}
            onConnect={graph.onConnect}
            onConnectEnd={graph.onConnectEnd}
            isValidConnection={graph.isValidConnection}
            onNodeClick={graph.onNodeClick}
            onSelectionChange={graph.onSelectionChange}
            onNodesDelete={(del) => {
              if (del.some((d) => d.id === sel)) setSel(null);
            }}
            snapToGrid
            snapGrid={GRID}
            // Un clic con la mano non ferma resta un clic, non un trascinamento.
            nodeDragThreshold={4}
            deleteKeyCode={["Backspace", "Delete"]}
            fitViewOptions={st.fitOptions}
            minZoom={0.2}
            maxZoom={2}
            forceColorMode={theme}
            proOptions={{ hideAttribution: true }}
            defaultEdgeOptions={{ type: "smoothstep" }}
            connectionLineStyle={{ stroke: "var(--primary)", strokeWidth: 2 }}
          >
            <Background variant={BackgroundVariant.Dots} gap={GRID[0]} size={1.2} color="var(--border)" />
            <Controls showInteractive={false} position="bottom-left" fitViewOptions={st.fitOptions} aria-label="Controlli del canvas">
              <ControlButton onClick={graph.toggleMinimap} aria-label={minimap ? "Nascondi la minimappa" : "Mostra la minimappa"} title={minimap ? "Nascondi la minimappa" : "Mostra la minimappa"} aria-pressed={minimap}>
                <MapIcon />
              </ControlButton>
            </Controls>
            {nodes.length > 0 && (
              <Panel position="top-left">
                <Button size="icon" className="size-10 rounded-full shadow-md" onClick={graph.openAdd} aria-label="Aggiungi nodo" title="Aggiungi nodo (A)">
                  <Plus className="size-5" />
                </Button>
              </Panel>
            )}
            {minimap && nodes.length > 0 && (
              <MiniMap<PluginNode>
                pannable
                zoomable
                position="bottom-right"
                ariaLabel="Minimappa del flow"
                className="checkmate-minimap"
                style={{ width: 168, height: 108 }}
                bgColor="var(--card)"
                maskColor="color-mix(in oklch, var(--background) 72%, transparent)"
                maskStrokeColor="var(--primary)"
                maskStrokeWidth={1}
                nodeColor={minimapColor}
                nodeStrokeColor={minimapStroke}
                nodeStrokeWidth={6}
                nodeBorderRadius={6}
                offsetScale={6}
              />
            )}
          </ReactFlow>
        </ErrorBoundary>
        {!nodes.length && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center p-4">
            <div className="pointer-events-auto flex max-w-sm flex-col items-center gap-3 rounded-xl border border-dashed bg-background/80 p-8 text-center backdrop-blur-sm">
              <Button size="lg" className="h-12 px-6 text-base" onClick={graph.openAdd}>
                <Plus className="size-5" /> Aggiungi il primo nodo
              </Button>
              <p className="text-xs text-muted-foreground">
                Scegli la tipologia (scansione, notifiche, IA…), poi il plugin. Scorciatoia: <kbd className="rounded border px-1">A</kbd>
              </p>
              {mode === "demo" && <div className="text-xs text-muted-foreground">(modalità demo: il flow resta in memoria)</div>}
            </div>
          </div>
        )}
      </div>
      <aside className="hidden w-80 shrink-0 border-l lg:block xl:w-96">
        <SidePanel st={st} view={view} graph={graph} run={run} />
      </aside>
    </div>
  );
}

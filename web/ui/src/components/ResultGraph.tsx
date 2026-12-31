// Il risultato "graph" di un plugin (exposure-graph, api-surface): nodi e
// archi disegnati con React Flow, in sola lettura. Caricato a parte
// (React.lazy in ResultView): React Flow serve solo a chi guarda un grafo.

import { useMemo } from "react";
import { Background, BackgroundVariant, Controls, MarkerType, Position, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useTheme } from "@/lib/theme";
import { kindTone, layoutGraph, type ResultGraphData } from "@/features/graph/resultGraph";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export default function ResultGraph({ graph }: { graph: ResultGraphData }) {
  const t = useT();
  const { theme } = useTheme();
  const { nodes, edges } = useMemo(() => {
    const pos = layoutGraph(graph);
    const nodes: Node[] = graph.nodes.map((n) => ({
      id: n.id,
      position: pos.get(n.id) ?? { x: 0, y: 0 },
      data: { label: n.label },
      // Il titolo mostra l'etichetta intera e il tipo, anche quando il nodo la taglia.
      ariaLabel: n.kind ? `${n.kind}: ${n.label}` : n.label,
      className: cn("!w-52 !rounded-md !border !px-2 !py-1.5 !text-xs !text-foreground truncate", kindTone(n.kind)),
      draggable: true,
      connectable: false,
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
    }));
    const edges: Edge[] = graph.edges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.type,
      type: "smoothstep",
      markerEnd: { type: MarkerType.ArrowClosed },
      labelStyle: { fontSize: 10 },
    }));
    return { nodes, edges };
  }, [graph]);

  return (
    <div className="space-y-1.5">
      <div className="h-96 rounded-md border" role="figure" aria-label={t("rg.graphAria", { n: graph.nodes.length, e: graph.edges.length })}>
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          minZoom={0.1}
          maxZoom={2}
          nodesConnectable={false}
          elementsSelectable={false}
          forceColorMode={theme}
          proOptions={{ hideAttribution: true }}
        >
          <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="var(--border)" />
          <Controls showInteractive={false} position="bottom-left" aria-label={t("rg.controlsAria")} />
        </ReactFlow>
      </div>
      <p className="text-xs text-muted-foreground">
        {t("rg.counts", { n: graph.nodes.length, e: graph.edges.length })}
        {graph.truncated && t("rg.truncated")}
      </p>
    </div>
  );
}

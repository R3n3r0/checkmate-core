// Stato derivato per il canvas: nodi e archi di vista (con il nodo Parametri e
// gli archi virtuali), nodi incompleti, nodo selezionato e ultimo esito.

import { useMemo } from "react";
import type { Edge } from "@xyflow/react";
import { configSummary, edgeOutcome, stepPositions } from "@/features/flow/nodeview";
import { type PluginNode } from "@/features/flow/convert";
import { missingRequired } from "@/features/flow/ports";
import { PARAMS_HANDLE, PARAMS_NODE_ID, paramEdgeId, paramLinks } from "@/features/flow/layout";
import { edgeStyle, type FlowNode } from "./helpers";
import type { EditorState } from "./useEditorState";

export function useEditorView(st: EditorState) {
  const { nodes, edges, runs, byId, params, paramsBox, blocked, sel, lastRun, savedRuns } = st;

  // Nodi che usano i parametri: li collega il nodo Parametri, con archi solo di vista.
  const links = useMemo(() => paramLinks(params, nodes.map((n) => ({ id: n.id, config: n.data.config }))), [params, nodes]);

  const viewNodes = useMemo(() => {
    const out: FlowNode[] = nodes.map((n) => {
      const refs = links.filter((l) => l.target === n.id).map((l) => l.param);
      return {
        ...n,
        data: {
          ...n.data,
          missing: missingRequired({ id: n.id, inputs: n.data.inputs, outputs: n.data.outputs }, edges),
          connectedIn: edges.filter((e) => e.target === n.id && e.targetHandle).map((e) => e.targetHandle!),
          connectedOut: edges.filter((e) => e.source === n.id && e.sourceHandle).map((e) => e.sourceHandle!),
          summary: configSummary(n.data.config, byId.get(n.data.pluginId)?.manifest?.config_schema),
          run: runs.get(n.id),
          paramRefs: refs,
          noInput: !refs.length && !edges.some((e) => e.target === n.id),
          policy: blocked.get(n.id),
        },
      };
    });
    if (params.length) {
      out.unshift({
        id: PARAMS_NODE_ID,
        type: "params",
        ...paramsBox,
        data: { params, used: [...new Set(links.map((l) => l.param))] },
        deletable: false,
        connectable: false,
        selectable: false,
      });
    }
    return out;
  }, [nodes, edges, runs, byId, links, params, paramsBox, blocked]);

  const viewEdges = useMemo(() => {
    const outType = new Map(nodes.map((n) => [n.id, new Map(n.data.outputs.map((p) => [p.name, p.type]))]));
    const inputs = new Map(nodes.map((n) => [n.id, n.data.inputs.map((p) => p.name)]));
    const steps = stepPositions(edges, (t) => inputs.get(t) ?? []);
    const real = edges.map((e) => {
      const isFindings = outType.get(e.source)?.get(e.sourceHandle ?? "") === "findings";
      const outcome = runs.size ? edgeOutcome(e.sourceHandle, runs.get(e.source), runs.get(e.target)) : null;
      const pathOptions = { borderRadius: 14, offset: 18, stepPosition: steps.get(e.id) ?? 0.5 };
      return {
        ...e,
        type: "smoothstep",
        pathOptions,
        // L'etichetta mostra il dato che scorre (nome della porta d'uscita).
        label: e.sourceHandle ?? undefined,
        labelShowBg: true,
        labelBgPadding: [4, 2] as [number, number],
        labelBgBorderRadius: 4,
        labelStyle: { fill: "var(--muted-foreground)", fontSize: 10, fontFamily: "ui-monospace, monospace" },
        labelBgStyle: { fill: "var(--card)", stroke: "var(--border)", strokeWidth: 0.5 },
        ...edgeStyle(isFindings, outcome),
      } as Edge;
    });
    if (!params.length) return real;
    const virtual: Edge[] = links.map((l) => ({
      id: paramEdgeId(l),
      source: PARAMS_NODE_ID,
      sourceHandle: l.param,
      target: l.target,
      targetHandle: PARAMS_HANDLE,
      type: "smoothstep",
      deletable: false,
      selectable: false,
      focusable: false,
      style: { stroke: "var(--primary)", strokeWidth: 1.2, strokeDasharray: "5 4", opacity: 0.55 },
    }));
    return [...real, ...virtual];
  }, [nodes, edges, runs, links, params.length]);

  const incomplete = nodes.filter((n) => missingRequired({ id: n.id, inputs: n.data.inputs, outputs: n.data.outputs }, edges).length).map((n) => ({
    name: n.data.name,
    missing: missingRequired({ id: n.id, inputs: n.data.inputs, outputs: n.data.outputs }, edges),
  }));

  const selNode = viewNodes.find((n): n is PluginNode => n.type === "plugin" && n.id === sel);

  // Ultima esecuzione da mostrare accanto a "Esegui": quella appena fatta
  // qui, altrimenti la più recente dello storico.
  const lastStatus = lastRun ? { id: lastRun.run.id, status: lastRun.run.status } : savedRuns.data?.[0] ? { id: savedRuns.data[0].id, status: savedRuns.data[0].status } : null;

  return { links, viewNodes, viewEdges, incomplete, selNode, lastStatus };
}

export type EditorView = ReturnType<typeof useEditorView>;

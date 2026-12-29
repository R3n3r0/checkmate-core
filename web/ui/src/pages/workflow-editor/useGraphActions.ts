// Interazioni del canvas: collegamenti, layout automatico, bozza, selezione e
// minimappa. Le mutazioni dei nodi arrivano da useNodeActions.

import { useCallback, useEffect } from "react";
import { addEdge, type Connection, type Edge, type FinalConnectionState, type IsValidConnection, type NodeMouseHandler, type OnSelectionChangeFunc } from "@xyflow/react";
import { toast } from "sonner";
import { writeStore } from "@/lib/storage";
import type { WorkflowDraft } from "@/api/types";
import type { PluginNode } from "@/features/flow/convert";
import { checkLink } from "@/features/flow/ports";
import { layoutFlow, NODE_H, overlapping, PARAMS_NODE_ID, paramLinks, paramsNodeSpot } from "@/features/flow/layout";
import { draftToFlow } from "@/features/flow/draft";
import { MINIMAP_KEY, newKey, type FlowNode } from "./helpers";
import { useNodeActions } from "./useNodeActions";
import type { EditorState } from "./useEditorState";
import type { EditorView } from "./useEditorView";

export function useGraphActions(st: EditorState, view: EditorView) {
  const { rf, fitOptions, measured, fitted, nodesRef, edgesRef, paramsRef, paramsBoxRef } = st;
  const { setNodes, setEdges, setSel, setName, setPanel, setPending, setParamsBox, setMinimap, setMobileSide, setOpenRun } = st;
  const { name, plugins, lastRun, touch } = st;
  const nodeActions = useNodeActions(st);

  const ports = (ns: PluginNode[]) => ns.map((n) => ({ id: n.id, inputs: n.data.inputs, outputs: n.data.outputs }));

  // Il layout cambia il meno possibile: l'ordine dentro le colonne è quello verticale attuale.
  const autoLayout = useCallback(() => {
    const ns = nodesRef.current;
    const ids = [...ns].sort((a, b) => a.position.y - b.position.y || a.position.x - b.position.x).map((n) => n.id);
    const heights = new Map(ns.map((n) => [n.id, n.measured?.height ?? NODE_H]));
    const ls = paramsRef.current.length ? paramLinks(paramsRef.current, ns.map((n) => ({ id: n.id, config: n.data.config }))) : [];
    if (ls.length) heights.set(PARAMS_NODE_ID, paramsBoxRef.current.measured?.height ?? 40 + 24 * paramsRef.current.length);
    const pos = layoutFlow(ids, edgesRef.current.map((e) => [e.source, e.target] as [string, string]), ls, heights);
    setNodes((cur) => cur.map((n) => ({ ...n, position: pos.get(n.id) ?? n.position })));
    const pp = pos.get(PARAMS_NODE_ID);
    setParamsBox((b) => ({ ...b, position: pp ?? paramsNodeSpot(ns.map((n) => ({ id: n.id, ...(pos.get(n.id) ?? n.position) }))) }));
    touch(false);
    requestAnimationFrame(() => void rf.fitView({ ...fitOptions, duration: 300 }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rf, fitOptions]);

  // Si inquadra solo quando i nodi hanno una misura (prima sarebbe troppo vicina).
  useEffect(() => {
    if (!measured || fitted.current) return;
    fitted.current = true;
    const boxes = nodesRef.current.map((n) => ({ id: n.id, x: n.position.x, y: n.position.y, w: n.measured?.width, h: n.measured?.height }));
    if (overlapping(boxes)) {
      autoLayout();
      return;
    }
    requestAnimationFrame(() => void rf.fitView(fitOptions));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [measured, rf, fitOptions]);

  const applyDraft = (draft: WorkflowDraft) => {
    const flow = draftToFlow(draft, plugins, newKey);
    setNodes(flow.nodes);
    setEdges(flow.edges);
    setSel(null);
    if (!name.trim() && draft.name) setName(draft.name);
    touch(true);
    requestAnimationFrame(() => void rf.fitView({ ...fitOptions, duration: 300 }));
    toast.success(
      draft.valid ? "Bozza applicata: rivedila e salva il flow" : "Bozza applicata con errori da correggere prima del salvataggio",
      draft.cron ? { description: `Dopo il salvataggio crea il trigger ${draft.cron} dal pannello Trigger.` } : undefined,
    );
  };

  const isValidConnection: IsValidConnection<Edge> = useCallback(
    (c) => checkLink({ source: c.source, target: c.target, sourceHandle: c.sourceHandle, targetHandle: c.targetHandle }, ports(nodesRef.current), edgesRef.current).ok,
    [],
  );

  const onConnect = useCallback(
    (c: Connection) => {
      const chk = checkLink(c, ports(nodesRef.current), edgesRef.current);
      if (!chk.ok) {
        toast.error(chk.reason);
        return;
      }
      setEdges((es) => addEdge({ ...c, id: `e${newKey()}` }, es));
      touch();
    },
    [setEdges],
  );

  // Un collegamento caduto nel vuoto apre "Aggiungi nodo" filtrato sui plugin che ricevono quel tipo.
  const onConnectEnd = useCallback(
    (ev: MouseEvent | TouchEvent, state: FinalConnectionState) => {
      if (state.isValid || !state.fromNode || !state.fromHandle || state.fromHandle.type !== "source") return;
      if (state.toNode) return;
      const src = nodesRef.current.find((n) => n.id === state.fromNode!.id);
      const port = src?.data.outputs.find((p) => p.name === state.fromHandle!.id);
      if (!src || !port) return;
      const pt = "changedTouches" in ev ? ev.changedTouches[0] : ev;
      setPending({ nodeId: src.id, port, at: rf.screenToFlowPosition({ x: pt.clientX, y: pt.clientY }) });
    },
    [rf],
  );

  // Selezione esplicita al clic su un punto qualunque del nodo.
  const onNodeClick: NodeMouseHandler<FlowNode> = useCallback(
    (ev, node) => {
      if (node.id === PARAMS_NODE_ID) {
        st.setEditingParams(true);
        return;
      }
      if (ev.shiftKey || ev.metaKey || ev.ctrlKey) return;
      setNodes((ns) => (ns.every((n) => !!n.selected === (n.id === node.id)) ? ns : ns.map((n) => ({ ...n, selected: n.id === node.id }))));
      setSel(node.id);
      setPanel("node");
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [setNodes],
  );

  const onSelectionChange: OnSelectionChangeFunc<FlowNode, Edge> = useCallback(({ nodes: s }) => {
    const plugin = s.filter((n) => n.id !== PARAMS_NODE_ID);
    const k = plugin.length === 1 ? plugin[0].id : null;
    setSel(k);
    if (k) setPanel("node");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggleMinimap = () => {
    setMinimap((v) => {
      writeStore(MINIMAP_KEY, v ? "off" : "on");
      return !v;
    });
  };

  const showLastRun = () => {
    if (lastRun) {
      setPanel("run");
      if (!window.matchMedia("(min-width: 1024px)").matches) setMobileSide(true);
    } else if (view.lastStatus) setOpenRun(view.lastStatus.id);
  };

  return { ...nodeActions, autoLayout, applyDraft, isValidConnection, onConnect, onConnectEnd, onNodeClick, onSelectionChange, toggleMinimap, showLastRun };
}

export type GraphActions = ReturnType<typeof useGraphActions>;

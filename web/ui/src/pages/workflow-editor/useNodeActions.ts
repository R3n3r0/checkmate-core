// Mutazioni dei nodi: aggiungere (anche da un collegamento), scegliere dal
// dialogo, modificare la config e rimuovere; più la scorciatoia da tastiera.

import { useEffect } from "react";
import { rememberRecent } from "@/features/flow/catalog";
import { nodeDataFromPlugin, type PluginNode } from "@/features/flow/convert";
import { schemaDefaults } from "@/features/schema/schema";
import type { Plugin, Port } from "@/api/types";
import { GRID, newKey, typing } from "./helpers";
import type { EditorState } from "./useEditorState";

export function useNodeActions(st: EditorState) {
  const { rf, canvasRef, nodesRef, pending, touch } = st;
  const { setNodes, setEdges, setSel, setPanel, setPending, setAdding, setMobileSide } = st;

  // Centro del canvas visibile, meno mezzo nodo (w-72); se lì c'è già un nodo si scala in diagonale.
  const canvasCenter = () => {
    const r = canvasRef.current?.getBoundingClientRect();
    const c = rf.screenToFlowPosition(r ? { x: r.left + r.width / 2, y: r.top + r.height / 2 } : { x: window.innerWidth / 2, y: window.innerHeight / 2 });
    return { x: c.x - 144, y: c.y - 60 };
  };

  const addNode = (p: Plugin, at?: { x: number; y: number }, link?: { from: string; port: string; input: string }, config?: Record<string, unknown>) => {
    const raw = at ?? canvasCenter();
    const snap = (v: number, g: number) => Math.round(v / g) * g;
    const pos = { x: snap(raw.x, GRID[0]), y: snap(raw.y, GRID[1]) };
    if (!at) {
      while (nodesRef.current.some((n) => Math.abs(n.position.x - pos.x) < 10 && Math.abs(n.position.y - pos.y) < 10)) {
        pos.x += 40;
        pos.y += 40;
      }
    }
    const key = newKey();
    const m = p.manifest;
    const node: PluginNode = {
      id: key,
      type: "plugin",
      position: pos,
      data: nodeDataFromPlugin(p, p.id, m?.name ?? p.name, { ...schemaDefaults(m?.config_schema), ...structuredClone(config ?? {}) }),
      selected: true,
    };
    setNodes((ns) => [...ns.map((n) => ({ ...n, selected: false })), node]);
    if (link) setEdges((es) => [...es, { id: `e${newKey()}`, source: link.from, sourceHandle: link.port, target: key, targetHandle: link.input }]);
    setSel(key);
    setPanel("node");
    touch();
  };

  const pick = (p: Plugin, input?: Port, config?: Record<string, unknown>) => {
    if (pending && input) addNode(p, pending.at, { from: pending.nodeId, port: pending.port.name, input: input.name }, config);
    else addNode(p, undefined, undefined, config);
    rememberRecent(p.id);
    setPending(null);
    setAdding(false);
    // Sotto lg l'ispettore è a scomparsa: lo si apre per configurare subito il nodo nuovo.
    if (!window.matchMedia("(min-width: 1024px)").matches) setMobileSide(true);
  };

  const openAdd = () => {
    setPending(null);
    setAdding(true);
  };

  // "A" o "+" aprono "Aggiungi nodo", se non si sta scrivendo in un campo.
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || e.repeat || typing(e.target)) return;
      if (e.key === "a" || e.key === "A" || e.key === "+") {
        e.preventDefault();
        setPending(null);
        setAdding(true);
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [setPending, setAdding]);

  const patchNode = (key: string, patch: Partial<PluginNode["data"]>) => {
    setNodes((ns) => ns.map((n) => (n.id === key ? { ...n, data: { ...n.data, ...patch } } : n)));
    touch();
  };

  const removeNode = (key: string) => {
    setNodes((ns) => ns.filter((n) => n.id !== key));
    setEdges((es) => es.filter((e) => e.source !== key && e.target !== key));
    setSel(null);
    touch();
  };

  return { addNode, pick, openAdd, patchNode, removeNode };
}

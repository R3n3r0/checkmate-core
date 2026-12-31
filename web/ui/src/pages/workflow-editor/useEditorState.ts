// Stato, riferimenti e query dell'editor. Un unico hook raccoglie ciò che gli
// altri hook (vista, azioni sul grafo, esecuzioni) e il render condividono.

import { useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { useEdgesState, useNodesState, useNodesInitialized, useReactFlow, type Edge } from "@xyflow/react";
import { useQueryClient } from "@tanstack/react-query";
import { useApiQuery, usePermissions, useRuns } from "@/hooks/api";
import { blockedNodes } from "@/lib/policy";
import { denyReasonKey } from "@/lib/permissions";
import { tr } from "@/lib/i18n";
import { useTheme } from "@/lib/theme";
import { useMode } from "@/api/mode";
import * as ep from "@/api/endpoints";
import type { ParamValues, Plugin, RunAssetsRequest, RunResponse, Workflow, WorkflowParam } from "@/api/types";
import { workflowToFlow, type NodeRunState, type PluginNode } from "@/features/flow/convert";
import { paramsNodeSpot } from "@/features/flow/layout";
import type { ParamsNode } from "@/features/flow/ParamsNodeView";
import { initialMinimap, type Pending } from "./helpers";

export function useEditorState(wfId: number | null, initial: Workflow | null, plugins: Plugin[]) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const mode = useMode();
  const { theme } = useTheme();
  // Un viewer può aprire e guardare il flow, ma non salvarlo né eseguirlo.
  const readOnlyKey = denyReasonKey(usePermissions(), "write");
  const readOnly = readOnlyKey ? tr(readOnlyKey) : undefined;
  const rf = useReactFlow<PluginNode, Edge>();
  const byId = useMemo(() => new Map(plugins.map((p) => [p.id, p])), [plugins]);

  const start = useMemo(() => (initial ? workflowToFlow(initial, plugins) : { nodes: [], edges: [] }), [initial, plugins]);
  const [nodes, setNodes, onNodesChange] = useNodesState<PluginNode>(start.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(start.edges);
  const [name, setName] = useState(initial?.name ?? "");
  const [id, setId] = useState<number | null>(wfId);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState<"save" | "run" | null>(null);
  const [runs, setRuns] = useState<Map<string, NodeRunState>>(new Map());
  const [lastRun, setLastRun] = useState<{ run: RunResponse; wf: Workflow } | null>(null);
  const [sel, setSel] = useState<string | null>(null);
  const [panel, setPanel] = useState<"node" | "run">("node");
  const [pending, setPending] = useState<Pending | null>(null);
  const [adding, setAdding] = useState(false);
  const [drafting, setDrafting] = useState(false);
  // Dettaglio del plugin aperto dall'ispettore: gli esempi si applicano a quel nodo.
  const [docsFor, setDocsFor] = useState<{ pluginId: string; nodeId: string } | null>(null);
  const [mobileSide, setMobileSide] = useState(false);
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);
  // undefined per un workflow nuovo senza scelta: il server lo mette nel
  // team di default di chi lo crea.
  const [team, setTeam] = useState<string | undefined>(initial?.team);
  // Parametri del workflow: si salvano con il flow.
  const [params, setParams] = useState<WorkflowParam[]>(initial?.params ?? []);
  // Il nodo Parametri vive solo nella vista: qui la sua posizione e la misura.
  const [paramsBox, setParamsBox] = useState<Pick<ParamsNode, "position" | "measured">>(() => ({
    position: paramsNodeSpot(start.nodes.map((n) => ({ id: n.id, x: n.position.x, y: n.position.y }))),
  }));
  const [revisions, setRevisions] = useState(false);
  const [editingParams, setEditingParams] = useState(false);
  // Valori chiesti prima di un run; error è il rifiuto del server di un tentativo precedente.
  const [ask, setAsk] = useState<{ wf: Workflow; initial?: ParamValues; assets?: RunAssetsRequest; error?: string } | null>(null);
  const [minimap, setMinimap] = useState(initialMinimap);
  // Pannello trigger/storico e dettaglio di un'esecuzione aperti dal riepilogo.
  const [sheet, setSheet] = useState<"triggers" | "runs" | null>(null);
  const [openRun, setOpenRun] = useState<number | null>(null);
  const canvasRef = useRef<HTMLDivElement>(null);
  const savedRuns = useRuns(id);

  // Inquadratura: con la minimappa accesa si lascia spazio in basso, così
  // non copre i nodi dell'ultima riga.
  const fitOptions = useMemo(
    () => ({ maxZoom: 1.1, padding: { top: "48px", left: "64px", right: "48px", bottom: minimap ? "136px" : "48px" } as const }),
    [minimap],
  );
  const measured = useNodesInitialized();
  const fitted = useRef(false);

  const nodesRef = useRef(nodes);
  nodesRef.current = nodes;
  const edgesRef = useRef(edges);
  edgesRef.current = edges;
  // Letto dal blocco di navigazione, che deve vedere il valore aggiornato
  // anche subito dopo un salvataggio (prima del render successivo).
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;
  const paramsRef = useRef(params);
  paramsRef.current = params;
  const paramsBoxRef = useRef(paramsBox);
  paramsBoxRef.current = paramsBox;

  // Previsione della policy sul workflow salvato: si accende sui nodi che
  // verrebbero fermati. Un errore qui non conta: la policy decide al lancio.
  const policyQ = useApiQuery(["workflow", id, "policy"], () => ep.workflowPolicy(id!), { enabled: id != null && mode === "live", retry: false, staleTime: 30_000 });
  const blocked = useMemo(() => blockedNodes(policyQ.data), [policyQ.data]);
  // Ingaggi/perimetro attivi, per offrire di legare il run a uno: solo gli
  // attivi decidono, quindi si filtrano qui.
  const ingaggiQ = useApiQuery(["engagements"], ep.listEngagements, { enabled: mode === "live", retry: false, staleTime: 30_000 });
  const ingaggiAttivi = useMemo(() => (ingaggiQ.data ?? []).filter((e) => e.stato === "attivo").map((e) => ({ id: e.id, nome: e.nome, livello: e.livello })), [ingaggiQ.data]);

  // Una modifica al grafo rende vecchio l'esito mostrato sul canvas: si
  // toglie (resta nella scheda Esecuzione). Spostare un nodo non conta.
  const touch = (graph = true) => {
    setDirty(true);
    if (graph) setRuns((r) => (r.size ? new Map() : r));
  };

  return {
    nav, qc, mode, theme, readOnly, rf, byId, plugins, start,
    nodes, setNodes, onNodesChange, edges, setEdges, onEdgesChange,
    name, setName, id, setId, dirty, setDirty, busy, setBusy, runs, setRuns,
    lastRun, setLastRun, sel, setSel, panel, setPanel, pending, setPending,
    adding, setAdding, drafting, setDrafting, docsFor, setDocsFor,
    mobileSide, setMobileSide, enabled, setEnabled, team, setTeam,
    params, setParams, paramsBox, setParamsBox, revisions, setRevisions,
    editingParams, setEditingParams, ask, setAsk, minimap, setMinimap,
    sheet, setSheet, openRun, setOpenRun, canvasRef, savedRuns,
    fitOptions, measured, fitted, nodesRef, edgesRef, dirtyRef, paramsRef, paramsBoxRef,
    policyQ, blocked, ingaggiAttivi, touch,
  };
}

export type EditorState = ReturnType<typeof useEditorState>;

import { describe, expect, it } from "vitest";
import type { DashboardSummary, FindingDetail, Plugin, RunResponse, Workflow } from "./types";
import { arr, normDashboard, normExport, normFindingDetail, normPage, normPlugins, normRevision, normRevisions, normRun, normRunAssets, normWorkflow } from "./normalize";
import { groupNodeRuns, mapSavedIds, workflowToFlow } from "@/features/flow/convert";

// Go serializza una slice nil come null: ogni lista deve tornare [].
const nul = null as never;

describe("normalizzazione delle liste", () => {
  it("arr", () => {
    expect(arr(null)).toEqual([]);
    expect(arr(undefined)).toEqual([]);
    expect(arr("x" as never)).toEqual([]);
    expect(arr([1])).toEqual([1]);
  });
  it("workflow con nodes ed edges null", () => {
    const w = normWorkflow({ id: 1, name: "w", enabled: true, params: nul, nodes: nul, edges: nul });
    expect(w.params).toEqual([]);
    expect(w.nodes).toEqual([]);
    expect(w.edges).toEqual([]);
  });
  it("run, pagine, finding e dashboard", () => {
    expect(normRun({ id: 1, workflow_id: 1, status: "SUCCESS", started_at: "", node_runs: nul } as RunResponse).node_runs).toEqual([]);
    expect(normPage(null)).toEqual({ items: [], total: 0 });
    expect(normPage({ items: nul, total: 3 })).toEqual({ items: [], total: 3 });
    expect(normFindingDetail({ events: nul } as unknown as FindingDetail).events).toEqual([]);
    const d = normDashboard({ top_assets: nul, recent_runs: nul } as unknown as DashboardSummary);
    expect(d.top_assets).toEqual([]);
    expect(d.recent_runs).toEqual([]);
  });
  it("plugin con porte, requires ed esempi null", () => {
    const [p] = normPlugins([
      { id: "x@1", name: "x", runtime: "subprocess", manifest: { name: "x", version: "1", category: "scan", ui: { type: "text" }, inputs: nul, outputs: nul, requires: nul, examples: [{ title: "e", chain: nul }] } },
    ] as Plugin[]);
    expect(p.manifest.inputs).toEqual([]);
    expect(p.manifest.outputs).toEqual([]);
    expect(p.manifest.requires).toEqual([]);
    expect(p.manifest.examples?.[0].chain).toEqual([]);
    expect(normPlugins(null)).toEqual([]);
    expect(normPlugins([{ id: "y@1", name: "y", runtime: "so", manifest: nul }])[0].manifest.inputs).toEqual([]);
  });
});

describe("conversione robusta anche senza normalizzazione", () => {
  it("workflowToFlow con nodes ed edges null non lancia", () => {
    const wf = { id: 1, name: "w", enabled: true, params: [], nodes: nul, edges: nul } as Workflow;
    expect(() => workflowToFlow(wf, [])).not.toThrow();
    expect(workflowToFlow(wf, nul)).toEqual({ nodes: [], edges: [] });
  });
  it("nodi presenti ed edges null", () => {
    const wf = { id: 1, name: "w", enabled: true, params: [], nodes: [{ id: 4, name: "a", plugin_id: "a@1", config: null, pos_x: 0, pos_y: 0 }], edges: nul } as Workflow;
    const f = workflowToFlow(wf, []);
    expect(f.nodes).toHaveLength(1);
    expect(f.edges).toEqual([]);
    expect(mapSavedIds([], { ...wf, nodes: nul })).toEqual(new Map());
    expect(groupNodeRuns(nul, new Map())).toEqual(new Map());
  });
});

describe("playbook e run sugli asset", () => {
  it("export con liste null", () => {
    const x = normExport({ format: "checkmate.workflow/v1", name: "w", params: nul, nodes: nul, edges: nul });
    expect(x.params).toEqual([]);
    expect(x.nodes).toEqual([]);
    expect(x.edges).toEqual([]);
  });
  it("versioni", () => {
    expect(normRevisions(nul)).toEqual([]);
    expect(normRevisions([{ version: 2, created_at: "t", name: nul, node_count: nul }])).toEqual([{ version: 2, created_at: "t", name: "", node_count: 0 }]);
    expect(normRevision({ version: 1, created_at: "t", workflow: nul }).workflow.nodes).toEqual([]);
  });
  it("run sugli asset", () => {
    expect(normRunAssets({ hosts: nul, skipped: nul })).toEqual({ hosts: [], skipped: 0 });
    expect(normRunAssets({ hosts: ["a"], skipped: 3 })).toEqual({ hosts: ["a"], skipped: 3 });
  });
});

describe("riepilogo e confronto dei run", () => {
  it("normDigest completa gravità, eventi e liste", async () => {
    const { normDigest, normRunSummaries, normRunSummaryResponse, normComparison } = await import("./normalize");
    expect(normDigest(undefined)).toBeUndefined();
    const d = normDigest({ findings: 2, by_severity: { high: 2 }, events: { new: 1 }, nodes: { SUCCESS: 3 }, hosts: nul } as never)!;
    expect(d.by_severity).toEqual({ critical: 0, high: 2, medium: 0, low: 0, info: 0 });
    expect(d.events).toEqual({ new: 1, resolved: 0, changed: 0, reopened: 0 });
    expect(d.hosts).toEqual([]);
    expect(d.host_count).toBe(0);

    expect(normRunSummaries(nul)).toEqual([]);
    expect(normRunSummaries([{ id: 1, workflow_id: 1, status: "SUCCESS", started_at: "x", summary: { findings: 0 } as never }])[0].summary?.events.new).toBe(0);

    const s = normRunSummaryResponse({ run_id: 1, workflow_id: 2, summary: nul, findings: nul });
    expect(s.findings).toEqual([]);
    expect(s.summary.findings).toBe(0);
    expect(normRunSummaryResponse({ run_id: 1, workflow_id: 2, summary: nul, findings: [{ fingerprint: "a" } as never] }).findings[0]).toMatchObject({ severity: "info", title: "", asset: "" });

    const c = normComparison({ base: { id: 1 }, target: { id: 2 }, added: nul, removed: nul, changed: nul, unchanged: nul, nodes: [{ node_id: 1, name: "a" }] } as never);
    expect(c.added).toEqual([]);
    expect(c.changed).toEqual([]);
    expect(c.unchanged).toBe(0);
    expect(c.nodes[0]).toMatchObject({ base_findings: 0, target_findings: 0 });
  });

  it("normRun porta il riepilogo normalizzato", () => {
    const r = normRun({ id: 1, workflow_id: 1, status: "SUCCESS", started_at: "x", node_runs: nul, summary: { findings: 1 } as never } as RunResponse);
    expect(r.summary?.by_severity.critical).toBe(0);
    expect(r.node_runs).toEqual([]);
  });
});

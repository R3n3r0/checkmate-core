import { describe, expect, it } from "vitest";
import type { Plugin, Workflow } from "@/api/types";
import { flowToRequest, groupNodeRuns, mapSavedIds, savedIdOf, workflowToFlow } from "./convert";
import { iterationPlan, layeredLayout } from "./graph";
import { cronProblem } from "./cron";

const plugins: Plugin[] = [
  {
    id: "csv@subprocess",
    name: "csv",
    runtime: "subprocess",
    manifest: { name: "csv", version: "0.1.0", category: "transform", inputs: [{ name: "in", type: "any" }], outputs: [{ name: "out", type: "any" }], ui: { type: "json" } },
  },
  {
    id: "collect@subprocess",
    name: "collect",
    runtime: "subprocess",
    manifest: { name: "collect", version: "0.1.0", category: "transform", collects: true, inputs: [{ name: "in", type: "any", required: true }], outputs: [{ name: "out", type: "any" }], ui: { type: "json" } },
  },
];

const wf: Workflow = {
  id: 7,
  name: "csv → collect",
  params: [],
  enabled: true,
  nodes: [
    { id: 11, name: "csv", plugin_id: "csv@subprocess", config: { mode: "iterate" }, pos_x: 40, pos_y: 80 },
    { id: 12, name: "collect", plugin_id: "collect@subprocess", config: null, pos_x: 340, pos_y: 80 },
    { id: 13, name: "vecchio", plugin_id: "rimosso@so", config: {}, pos_x: 640, pos_y: 80 },
  ],
  edges: [
    { id: 1, from_node_id: 11, from_port: "out", to_node_id: 12, to_port: "in" },
    { id: 2, from_node_id: 12, from_port: "out", to_node_id: 99, to_port: "in" },
  ],
};

describe("workflowToFlow", () => {
  const { nodes, edges } = workflowToFlow(wf, plugins);
  it("crea un nodo per ogni nodo dell'API, con porte dal manifest e posizione", () => {
    expect(nodes.map((n) => n.id)).toEqual(["n11", "n12", "n13"]);
    expect(nodes[0].position).toEqual({ x: 40, y: 80 });
    expect(nodes[0].data.outputs).toEqual([{ name: "out", type: "any", description: undefined }]);
    expect(nodes[1].data.collects).toBe(true);
    expect(nodes[1].data.config).toEqual({});
  });
  it("segnala i plugin non installati", () => {
    expect(nodes[2].data.missingPlugin).toBe(true);
    expect(nodes[2].data.inputs).toEqual([]);
  });
  it("gli edge usano le porte come handle e scartano i nodi inesistenti", () => {
    expect(edges).toEqual([{ id: "e1", source: "n11", sourceHandle: "out", target: "n12", targetHandle: "in" }]);
  });
});

describe("flowToRequest", () => {
  it("produce la forma di POST/PUT con chiavi, porte e posizioni intere", () => {
    const { nodes, edges } = workflowToFlow(wf, plugins);
    nodes[0].position = { x: 40.6, y: 79.4 };
    const req = flowToRequest("nuovo", nodes, edges, false);
    expect(req).toEqual({
      name: "nuovo",
      enabled: false,
      nodes: [
        { id: 11, key: "n11", name: "csv", plugin_id: "csv@subprocess", config: { mode: "iterate" }, pos_x: 41, pos_y: 79 },
        { id: 12, key: "n12", name: "collect", plugin_id: "collect@subprocess", config: {}, pos_x: 340, pos_y: 80 },
        { id: 13, key: "n13", name: "vecchio", plugin_id: "rimosso@so", config: {}, pos_x: 640, pos_y: 80 },
      ],
      edges: [{ from_key: "n11", from_port: "out", to_key: "n12", to_port: "in" }],
    });
  });
  it("i nodi nuovi del canvas non hanno id, quelli salvati sì", () => {
    const { nodes, edges } = workflowToFlow(wf, plugins);
    const nuovo = { ...nodes[0], id: "kabc1", position: { x: 0, y: 0 } };
    const req = flowToRequest("x", [nuovo, nodes[1]], edges);
    expect("id" in req.nodes[0]).toBe(false);
    expect(req.nodes[1].id).toBe(12);
  });
  it("savedIdOf riconosce solo le chiavi n<ID>", () => {
    expect(savedIdOf("n42")).toBe(42);
    expect(savedIdOf("n0")).toBeUndefined();
    expect(savedIdOf("kn42")).toBeUndefined();
    expect(savedIdOf("n42x")).toBeUndefined();
    expect(savedIdOf("n99999999999999999999")).toBeUndefined();
  });
  it("senza enabled il campo non viene inviato", () => {
    const { nodes, edges } = workflowToFlow(wf, plugins);
    expect("enabled" in flowToRequest("x", nodes, edges)).toBe(false);
  });
  it("andata e ritorno conserva la topologia", () => {
    const { nodes, edges } = workflowToFlow(wf, plugins);
    const req = flowToRequest(wf.name, nodes, edges);
    expect(req.edges.length).toBe(1);
    expect(req.nodes.map((n) => n.plugin_id)).toEqual(wf.nodes.map((n) => n.plugin_id));
  });
});

describe("node_runs", () => {
  it("mapSavedIds abbina gli ID nuovi alle chiavi per posizione", () => {
    const { nodes } = workflowToFlow(wf, plugins);
    const saved: Workflow = { ...wf, nodes: wf.nodes.map((n) => ({ ...n, id: n.id + 100 })) };
    expect([...mapSavedIds(nodes, saved)]).toEqual([
      [111, "n11"],
      [112, "n12"],
      [113, "n13"],
    ]);
  });
  it("groupNodeRuns tiene tutti i giri e lo stato peggiore", () => {
    const m = groupNodeRuns(
      [
        { node_id: 11, status: "SUCCESS" },
        { node_id: 12, status: "SUCCESS", iteration: "1" },
        { node_id: 12, status: "FAILED", iteration: "2", error: "boom" },
        { node_id: 13, status: "SKIPPED" },
      ],
      new Map([
        [11, "a"],
        [12, "b"],
        [13, "c"],
      ]),
    );
    expect(m.get("a")?.status).toBe("SUCCESS");
    expect(m.get("b")?.status).toBe("FAILED");
    expect(m.get("b")?.giri.length).toBe(2);
    expect(m.get("b")?.error).toBe("boom");
    expect(m.get("c")?.status).toBe("SKIPPED");
    expect(m.get("a")?.reused).toBe(false);
  });
  it("groupNodeRuns segna riusato solo un nodo con tutti i giri riusati", () => {
    const m = groupNodeRuns(
      [
        { node_id: 11, status: "SUCCESS", reused: true },
        { node_id: 12, status: "SUCCESS", iteration: "0", reused: true },
        { node_id: 12, status: "SUCCESS", iteration: "1", reused: true },
        { node_id: 13, status: "SUCCESS" },
      ],
      new Map([
        [11, "a"],
        [12, "b"],
        [13, "c"],
      ]),
    );
    expect(m.get("a")?.reused).toBe(true);
    expect(m.get("b")?.reused).toBe(true);
    expect(m.get("c")?.reused).toBe(false);
  });
});

describe("grafo", () => {
  it("iterationPlan: i nodi a valle di un iteratore girano in ciclo finché un collettore non lo chiude", () => {
    const plan = iterationPlan([1, 2, 3, 4], [[1, 2], [2, 3], [3, 4]], new Set([1]), (id) => id === 3);
    expect(plan).toEqual([
      { id: 1, loops: 0 },
      { id: 2, loops: 1 },
      { id: 3, loops: 0 },
      { id: 4, loops: 0 },
    ]);
  });
  it("layeredLayout mette ogni nodo dopo i suoi genitori", () => {
    const pos = layeredLayout(["c", "a", "b"], [["a", "b"], ["b", "c"]], { colWidth: 300 });
    expect(pos.get("a")!.x).toBeLessThan(pos.get("b")!.x);
    expect(pos.get("b")!.x).toBeLessThan(pos.get("c")!.x);
  });
  it("cronProblem impone l'intervallo minimo di un minuto", () => {
    expect(cronProblem("*/5 * * * *")).toBeNull();
    expect(cronProblem("@every 1m")).toBeNull();
    expect(cronProblem("@every 1h30m")).toBeNull();
    expect(cronProblem("@every 30s")).not.toBeNull();
    expect(cronProblem("*/10 * * * * *")).not.toBeNull();
    expect(cronProblem("@hourly")).toBeNull();
  });
});

import { describe, expect, it } from "vitest";
import type { Plugin, WorkflowDraft } from "@/api/types";
import { draftEdgeLines, draftNodeLines, draftToFlow, promptProblem } from "./draft";
import { flowToRequest, savedIdOf } from "./convert";

const plugins: Plugin[] = [
  {
    id: "port-scan@subprocess",
    name: "port-scan",
    runtime: "subprocess",
    manifest: { name: "port-scan", version: "0.1.0", category: "scan", inputs: [{ name: "host", type: "any" }], outputs: [{ name: "findings", type: "findings" }], ui: { type: "table" } },
  },
  {
    id: "notify@subprocess",
    name: "notify",
    runtime: "subprocess",
    manifest: { name: "notify", version: "0.1.0", category: "alert", inputs: [{ name: "findings", type: "findings" }], outputs: [], ui: { type: "text" } },
  },
];

const draft: WorkflowDraft = {
  name: "Porte e notifica",
  nodes: [
    { key: "n1", name: "Scansione", plugin_id: "port-scan@subprocess", config: { host: "10.0.0.5" }, pos_x: 0, pos_y: 0 },
    { key: "n2", name: "", plugin_id: "notify@subprocess", config: { channel: "slack", webhook_url_env: "SLACK_WEBHOOK" }, pos_x: 400, pos_y: 0 },
    { key: "n3", name: "Sparito", plugin_id: "rimosso@subprocess", pos_x: 800, pos_y: 0 },
  ],
  edges: [
    { from_key: "n1", from_port: "findings", to_key: "n2", to_port: "findings" },
    { from_key: "n9", from_port: "x", to_key: "n2", to_port: "findings" },
  ],
  cron: "0 8 * * 1",
  notes: "",
  valid: true,
  rounds: 1,
  model: "m",
  endpoint: "",
  format: "json_schema",
};

describe("draftToFlow", () => {
  let seq = 0;
  const key = () => `k${seq++}`;

  it("dà chiavi nuove: le chiavi del modello non diventano ID di nodi salvati", () => {
    const flow = draftToFlow(draft, plugins, key);
    expect(flow.nodes.map((n) => n.id).every((id) => savedIdOf(id) === undefined)).toBe(true);
    const req = flowToRequest("x", flow.nodes, flow.edges);
    expect(req.nodes.every((n) => n.id === undefined)).toBe(true);
    // L'edge con un nodo inesistente cade; l'altro segue le chiavi nuove.
    expect(req.edges).toHaveLength(1);
    expect(req.edges[0]).toMatchObject({ from_key: flow.nodes[0].id, from_port: "findings", to_key: flow.nodes[1].id, to_port: "findings" });
  });

  it("porte dal manifest, nome di ripiego e plugin mancanti segnalati", () => {
    const flow = draftToFlow(draft, plugins, key);
    expect(flow.nodes[0].data.outputs.map((p) => p.name)).toEqual(["findings"]);
    expect(flow.nodes[1].data.name).toBe("notify@subprocess");
    expect(flow.nodes[2].data.missingPlugin).toBe(true);
    expect(flow.nodes[2].data.config).toEqual({});
    // La config è una copia: modificarla nel canvas non tocca la bozza.
    flow.nodes[0].data.config.host = "altro";
    expect(draft.nodes[0].config?.host).toBe("10.0.0.5");
  });

  it("riassunti leggibili", () => {
    expect(draftNodeLines(draft, plugins)[0]).toBe("Scansione · port-scan");
    expect(draftEdgeLines(draft)[0]).toBe("Scansione.findings → notify@subprocess.findings");
  });

  it("regge liste null dal server", () => {
    const vuota = { ...draft, nodes: null, edges: null } as unknown as WorkflowDraft;
    expect(draftToFlow(vuota, plugins, key)).toEqual({ nodes: [], edges: [] });
  });
});

describe("promptProblem", () => {
  it("limiti della descrizione", () => {
    expect(promptProblem("  ")).toMatch(/Descrivi/);
    expect(promptProblem("corta")).toMatch(/breve/);
    expect(promptProblem("a".repeat(4001))).toMatch(/4000/);
    expect(promptProblem("Scansiona 10.0.0.5 ogni giorno")).toBeNull();
  });
});

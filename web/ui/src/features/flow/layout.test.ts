import { describe, expect, it } from "vitest";
import type { Edge } from "@xyflow/react";
import { layoutFlow, NODE_H, NODE_W, overlapping, PARAMS_HANDLE, PARAMS_NODE_ID, paramEdgeId, paramLinks, paramsNodeSpot } from "./layout";
import { flowToRequest, type PluginNode } from "./convert";

const node = (id: string, config: Record<string, unknown> = {}, x = 0, y = 0): PluginNode => ({
  id,
  type: "plugin",
  position: { x, y },
  data: { name: id, pluginId: "eco@so", category: "", config, inputs: [], outputs: [], collects: false },
});

describe("overlapping", () => {
  it("nodi tutti a 0,0 si sovrappongono", () => {
    expect(overlapping([{ id: "a", x: 0, y: 0 }, { id: "b", x: 0, y: 0 }])).toBe(true);
  });
  it("nodi distanti no, e un nodo solo no", () => {
    expect(overlapping([{ id: "a", x: 0, y: 0 }, { id: "b", x: NODE_W + 10, y: 0 }])).toBe(false);
    expect(overlapping([{ id: "a", x: 0, y: 0 }, { id: "b", x: 0, y: NODE_H + 1 }])).toBe(false);
    expect(overlapping([{ id: "a", x: 0, y: 0 }])).toBe(false);
  });
  it("usa la misura vera quando c'è", () => {
    expect(overlapping([{ id: "a", x: 0, y: 0, w: 100, h: 50 }, { id: "b", x: 120, y: 0 }])).toBe(false);
    expect(overlapping([{ id: "a", x: 0, y: 0, w: 300, h: 50 }, { id: "b", x: 120, y: 0 }])).toBe(true);
  });
});

describe("paramLinks", () => {
  it("collega ogni parametro ai nodi che lo usano, anche annidato", () => {
    const defs = [
      { name: "host", type: "string" as const },
      { name: "domain", type: "string" as const },
      { name: "unused", type: "string" as const },
    ];
    const links = paramLinks(defs, [
      { id: "a", config: { url: "https://{{params.host}}/" } },
      { id: "b", config: { domains: ["{{ params.domain }}"], x: { y: "{{params.host}}" } } },
      { id: "c", config: { fixed: "example.com" } },
    ]);
    expect(links).toEqual([
      { param: "host", target: "a" },
      { param: "host", target: "b" },
      { param: "domain", target: "b" },
    ]);
  });
  it("ignora i parametri non dichiarati", () => {
    expect(paramLinks([], [{ id: "a", config: { u: "{{params.host}}" } }])).toEqual([]);
  });
});

describe("layoutFlow", () => {
  it("14 nodi a 0,0 senza edge non si sovrappongono più, e il nodo Parametri sta a sinistra", () => {
    const ids = Array.from({ length: 14 }, (_, i) => `n${i}`);
    const links = ids.slice(0, 10).map((id) => ({ param: "host", target: id }));
    const heights = new Map(ids.map((id) => [id, NODE_H]));
    const pos = layoutFlow(ids, [["n10", "n11"]], links, heights);
    const boxes = ids.map((id) => ({ id, ...pos.get(id)! }));
    expect(overlapping(boxes)).toBe(false);
    const p = pos.get(PARAMS_NODE_ID)!;
    for (const l of links) expect(pos.get(l.target)!.x).toBeGreaterThan(p.x);
  });
  it("senza parametri non c'è il nodo Parametri", () => {
    const pos = layoutFlow(["a", "b"], [["a", "b"]], [], new Map());
    expect(pos.has(PARAMS_NODE_ID)).toBe(false);
    expect(pos.get("b")!.x).toBeGreaterThan(pos.get("a")!.x);
  });
});

describe("nodo Parametri e salvataggio", () => {
  it("archi e nodo virtuali non finiscono nel payload", () => {
    const nodes = [node("n1", { url: "{{params.host}}" }), node("n2")];
    const virtual: Edge = { id: paramEdgeId({ param: "host", target: "n1" }), source: PARAMS_NODE_ID, sourceHandle: "host", target: "n1", targetHandle: PARAMS_HANDLE };
    const real: Edge = { id: "e1", source: "n1", sourceHandle: "out", target: "n2", targetHandle: "in" };
    const req = flowToRequest("w", nodes, [real, virtual]);
    expect(req.nodes.map((n) => n.key)).toEqual(["n1", "n2"]);
    expect(req.edges).toEqual([{ from_key: "n1", from_port: "out", to_key: "n2", to_port: "in" }]);
  });
  it("posizione di ripiego a sinistra dei nodi", () => {
    expect(paramsNodeSpot([{ id: "a", x: 100, y: 50 }, { id: "b", x: 500, y: 20 }])).toEqual({ x: -300, y: 20 });
    expect(paramsNodeSpot([])).toEqual({ x: 40, y: 40 });
  });
});

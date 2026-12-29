import { describe, expect, it } from "vitest";
import { checkLink, compatibleInputs, isCompatible, missingRequired, type NodePorts } from "./ports";

describe("isCompatible", () => {
  it("accetta tipi uguali e rifiuta tipi diversi", () => {
    expect(isCompatible("portlist", "portlist")).toBe(true);
    expect(isCompatible("portlist", "report")).toBe(false);
  });
  it("any è compatibile con tutto, da entrambi i lati", () => {
    expect(isCompatible("any", "inventory")).toBe(true);
    expect(isCompatible("inventory", "any")).toBe(true);
    expect(isCompatible("any", "any")).toBe(true);
  });
  it("unscoped si collega solo a unscoped, nemmeno ad any", () => {
    expect(isCompatible("unscoped", "unscoped")).toBe(true);
    expect(isCompatible("unscoped", "any")).toBe(false);
    expect(isCompatible("any", "unscoped")).toBe(false);
    expect(isCompatible("unscoped", "host")).toBe(false);
  });
  it("un tipo mancante non è compatibile", () => {
    expect(isCompatible("", "any")).toBe(false);
    expect(isCompatible(undefined, "x")).toBe(false);
  });
});

const nodes: NodePorts[] = [
  { id: "scan", inputs: [{ name: "host", type: "host" }], outputs: [{ name: "open_ports", type: "portlist" }] },
  { id: "inv", inputs: [], outputs: [{ name: "baseline", type: "inventory" }] },
  {
    id: "diff",
    inputs: [
      { name: "baseline", type: "inventory", required: true },
      { name: "open_ports", type: "portlist", required: true },
    ],
    outputs: [{ name: "drift", type: "alert" }],
  },
  { id: "router", inputs: [{ name: "context", type: "any" }], outputs: [{ name: "out", type: "any" }] },
];

describe("checkLink", () => {
  it("accetta un collegamento fra tipi uguali", () => {
    expect(checkLink({ source: "scan", sourceHandle: "open_ports", target: "diff", targetHandle: "open_ports" }, nodes, []).ok).toBe(true);
  });
  it("rifiuta tipi incompatibili con un motivo", () => {
    const r = checkLink({ source: "scan", sourceHandle: "open_ports", target: "diff", targetHandle: "baseline" }, nodes, []);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain("portlist → inventory");
  });
  it("accetta any in uscita verso un tipo concreto", () => {
    expect(checkLink({ source: "router", sourceHandle: "out", target: "diff", targetHandle: "baseline" }, nodes, []).ok).toBe(true);
  });
  it("rifiuta un ingresso già collegato", () => {
    const edges = [{ source: "inv", sourceHandle: "baseline", target: "diff", targetHandle: "baseline" }];
    expect(checkLink({ source: "router", sourceHandle: "out", target: "diff", targetHandle: "baseline" }, nodes, edges).ok).toBe(false);
  });
  it("rifiuta i cicli e i collegamenti a sé stessi", () => {
    const edges = [{ source: "router", sourceHandle: "out", target: "scan", targetHandle: "host" }];
    expect(checkLink({ source: "scan", sourceHandle: "open_ports", target: "router", targetHandle: "context" }, nodes, edges).ok).toBe(false);
    expect(checkLink({ source: "router", sourceHandle: "out", target: "router", targetHandle: "context" }, nodes, []).ok).toBe(false);
  });
  it("rifiuta porte inesistenti", () => {
    expect(checkLink({ source: "scan", sourceHandle: "nope", target: "diff", targetHandle: "open_ports" }, nodes, []).ok).toBe(false);
  });
});

describe("missingRequired / compatibleInputs", () => {
  it("elenca gli ingressi obbligatori scollegati", () => {
    const edges = [{ source: "inv", sourceHandle: "baseline", target: "diff", targetHandle: "baseline" }];
    expect(missingRequired(nodes[2], edges)).toEqual(["open_ports"]);
    expect(missingRequired(nodes[0], [])).toEqual([]);
  });
  it("filtra gli ingressi che accettano un tipo", () => {
    expect(compatibleInputs(nodes[2].inputs, "inventory").map((p) => p.name)).toEqual(["baseline"]);
    expect(compatibleInputs(nodes[2].inputs, "any").map((p) => p.name)).toEqual(["baseline", "open_ports"]);
  });
});

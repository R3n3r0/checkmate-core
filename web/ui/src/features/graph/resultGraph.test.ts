import { describe, expect, it } from "vitest";
import { MAX_EDGES, MAX_NODES, graphFromRender, kindTone, layoutGraph } from "./resultGraph";

const fp = (n: number) => n.toString(16).padStart(32, "0");

describe("graphFromRender", () => {
  it("legge nodi e archi, scartando gli archi verso nodi assenti", () => {
    const g = graphFromRender({
      nodes: [
        { id: "a", label: "web.example.com", kind: "asset" },
        { id: "b", label: "443/https", kind: "service" },
        { id: 3, label: "id non stringa" },
      ],
      edges: [
        { source: "a", target: "b", type: "exposes" },
        { source: "a", target: "b", type: "exposes" },
        { source: "a", target: "zzz", type: "exposes" },
      ],
    });
    expect(g?.nodes.map((n) => n.id)).toEqual(["a", "b"]);
    expect(g?.edges).toHaveLength(1);
    expect(g?.edges[0]).toMatchObject({ source: "a", target: "b", type: "exposes" });
    expect(g?.truncated).toBe(false);
  });

  it("ricava i nodi dalle relazioni, con etichette e tipi dei capi", () => {
    const g = graphFromRender({
      relations: [
        { src: fp(1), dst: fp(2), type: "runs", src_label: "prod/api", src_kind: "workload", dst_label: "ghcr.io/x:1", dst_kind: "image" },
        { src: fp(2), dst: fp(3), type: "has-finding" },
        { src: fp(2), type: "senza dst" },
      ],
    });
    expect(g?.nodes).toHaveLength(3);
    expect(g?.nodes[0]).toMatchObject({ label: "prod/api", kind: "workload" });
    // Senza etichetta, l'impronta accorciata.
    expect(g?.nodes[2].label).toBe(fp(3).slice(0, 8) + "…");
    expect(g?.edges.map((e) => e.type)).toEqual(["runs", "has-finding"]);
  });

  it("ripulisce e accorcia le etichette", () => {
    const g = graphFromRender({ nodes: [{ id: "a", label: "riga\nfalsa" + "x".repeat(300) }] });
    expect(g?.nodes[0].label).not.toContain("\n");
    expect(g?.nodes[0].label.length).toBeLessThanOrEqual(120);
  });

  it("taglia oltre i tetti e lo dice", () => {
    const nodes = Array.from({ length: MAX_NODES + 10 }, (_, i) => ({ id: `n${i}` }));
    const edges = Array.from({ length: MAX_EDGES + 10 }, (_, i) => ({ source: "n0", target: `n${(i % (MAX_NODES - 1)) + 1}`, type: `t${i}` }));
    const g = graphFromRender({ nodes, edges });
    expect(g?.nodes).toHaveLength(MAX_NODES);
    expect(g?.edges).toHaveLength(MAX_EDGES);
    expect(g?.truncated).toBe(true);
    expect(graphFromRender({ nodes: [{ id: "a" }], truncated: true })?.truncated).toBe(true);
  });

  it("ritorna null senza nulla da disegnare", () => {
    for (const r of [null, undefined, "x", [], {}, { rows: [] }, { nodes: [] }, { relations: [{ src: "a" }] }]) {
      expect(graphFromRender(r)).toBeNull();
    }
  });
});

describe("layoutGraph", () => {
  it("mette ogni nodo a destra dei suoi predecessori", () => {
    const g = graphFromRender({
      nodes: [{ id: "a" }, { id: "b" }, { id: "c" }],
      edges: [
        { source: "a", target: "b" },
        { source: "b", target: "c" },
        { source: "c", target: "a" }, // un ciclo non blocca il layout
      ],
    })!;
    const pos = layoutGraph(g);
    expect(pos.size).toBe(3);
    expect(pos.get("b")!.x).toBeGreaterThan(pos.get("a")!.x);
  });
});

describe("kindTone", () => {
  it("ha un colore per i tipi noti e uno neutro per gli altri", () => {
    expect(kindTone("finding")).toContain("red");
    expect(kindTone("sconosciuto")).toBe(kindTone(undefined));
  });
});

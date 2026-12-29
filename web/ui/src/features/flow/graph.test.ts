import { describe, expect, it } from "vitest";
import { crossings, layeredLayout, orderLayers } from "./graph";

describe("orderLayers", () => {
  it("toglie gli incroci di un grafo che li può evitare", () => {
    // a→y, b→x: nell'ordine dato i due archi si incrociano.
    const layers = [
      ["a", "b"],
      ["x", "y"],
    ];
    const edges: [string, string][] = [
      ["a", "y"],
      ["b", "x"],
    ];
    expect(crossings(layers, edges)).toBe(1);
    expect(crossings(orderLayers(layers, edges), edges)).toBe(0);
  });
  it("non peggiora mai l'ordine di partenza e conserva i nodi", () => {
    const layers = [["s1", "s2", "s3"], ["m1", "m2"], ["t"]];
    const edges: [string, string][] = [
      ["s1", "m2"],
      ["s2", "m1"],
      ["s3", "m2"],
      ["m1", "t"],
      ["m2", "t"],
    ];
    const out = orderLayers(layers, edges);
    expect(crossings(out, edges)).toBeLessThan(crossings(layers, edges));
    expect(out.map((l) => [...l].sort())).toEqual(layers.map((l) => [...l].sort()));
  });
  it("senza incroci lascia l'ordine dato", () => {
    const layers = [["a", "b"], ["c"]];
    expect(orderLayers(layers, [["a", "c"]])).toEqual(layers);
  });
});

describe("layeredLayout", () => {
  it("dispone a livelli senza incroci evitabili", () => {
    const edges: [string, string][] = [
      ["a", "y"],
      ["b", "x"],
    ];
    const pos = layeredLayout(["a", "b", "x", "y"], edges, { colWidth: 100 });
    expect(pos.get("x")!.x).toBe(140);
    // a sta sopra b, quindi y (figlio di a) sta sopra x.
    expect(pos.get("a")!.y < pos.get("b")!.y).toBe(pos.get("y")!.y < pos.get("x")!.y);
  });
  it("avvicina ai figli una sorgente che alimenta solo l'ultima colonna", () => {
    const edges: [string, string][] = [
      ["a", "b"],
      ["b", "c"],
      ["s", "c"],
    ];
    const pos = layeredLayout(["a", "b", "c", "s"], edges, { colWidth: 100 });
    expect(pos.get("s")!.x).toBe(pos.get("b")!.x);
  });
  it("centra le colonne più corte", () => {
    const pos = layeredLayout(["a", "b", "c"], [["a", "c"], ["b", "c"]], { rowHeight: 100, gap: 20 });
    expect(pos.get("c")!.y).toBe(40 + 60);
  });
});

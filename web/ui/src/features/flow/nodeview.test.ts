import { describe, expect, it } from "vitest";
import type { JSONSchema, NodeRun, Port } from "@/api/types";
import {
  configSummary,
  countsFromCumulative,
  edgeOutcome,
  findingCounts,
  formatDuration,
  nonZero,
  portLabel,
  stepPositions,
  totalDuration,
  visibleInputs,
} from "./nodeview";

const schema: JSONSchema = {
  type: "object",
  properties: {
    url: { type: "string", title: "URL di base" },
    concurrency: { type: "integer", default: 4 },
    insecure_tls: { type: "boolean", default: false },
    title: { type: "string", title: "Titolo" },
    format: { type: "string", title: "Formato", default: "markdown" },
  },
};

describe("configSummary", () => {
  it("mostra il bersaglio prima di tutto il resto", () => {
    expect(configSummary({ concurrency: 8, url: "http://127.0.0.1:8766" }, schema).text).toBe("http://127.0.0.1:8766");
  });
  it("unisce fino a due campi bersaglio, liste comprese", () => {
    expect(configSummary({ host: "10.0.0.1", ports: [22, 80, 443] }, undefined).text).toBe("10.0.0.1 · 22, 80, 443");
    expect(configSummary({ url: "a", host: "b", ports: [1] }, undefined).text).toBe("a · b");
  });
  it("senza bersaglio usa i primi valori diversi dal default, col titolo", () => {
    expect(configSummary({ concurrency: 4, format: "markdown", title: "Report locale" }, schema).text).toBe("Titolo: Report locale");
    expect(configSummary({ concurrency: 9, title: "R" }, schema).text).toBe("concurrency: 9 · Titolo: R");
  });
  it("ignora booleani, oggetti e stringhe vuote", () => {
    expect(configSummary({ insecure_tls: true, url: "", extra: { a: 1 } }, schema).text).toBe("");
  });
  it("segnala i campi obbligatori mancanti", () => {
    const s = configSummary({ url: "" }, { ...schema, required: ["url", "title"] });
    expect(s.missing).toEqual(["url", "title"]);
  });
  it("tronca i testi lunghi con i puntini", () => {
    const t = configSummary({ url: "x".repeat(300) }, undefined).text;
    expect(t.length).toBe(140);
    expect(t.endsWith("…")).toBe(true);
  });
});

const fp = (name: string, required = false, type = "findings"): Port => ({ name, type, required });

describe("portLabel", () => {
  const ins = [fp("findings", true), fp("findings_b"), fp("findings_c")];
  it("numera le porte gemelle", () => {
    expect(portLabel("findings", ins)).toBe("findings");
    expect(portLabel("findings_b", ins)).toBe("findings (2)");
    expect(portLabel("findings_c", ins)).toBe("findings (3)");
  });
  it("senza la porta base resta il nome, con gli spazi", () => {
    expect(portLabel("open_ports", [fp("open_ports")])).toBe("open ports");
    expect(portLabel("value_b", [])).toBe("value b");
  });
});

describe("visibleInputs", () => {
  const ins = [fp("findings", true), fp("findings_b"), fp("findings_c"), fp("baseline", false, "inventory")];
  it("nasconde i facoltativi scollegati oltre il primo del tipo", () => {
    const v = visibleInputs(ins, new Set());
    expect(v.shown.map((p) => p.name)).toEqual(["findings", "baseline"]);
    expect(v.hidden.map((p) => p.name)).toEqual(["findings_b", "findings_c"]);
  });
  it("tiene in vista quelli collegati", () => {
    expect(visibleInputs(ins, new Set(["findings_c"])).shown.map((p) => p.name)).toEqual(["findings", "findings_c", "baseline"]);
  });
  it("durante un trascinamento mostra tutti i compatibili", () => {
    expect(visibleInputs(ins, new Set(), { dragType: "findings" }).hidden).toEqual([]);
    expect(visibleInputs(ins, new Set(), { dragType: "inventory" }).hidden.map((p) => p.name)).toEqual(["findings_b", "findings_c"]);
    expect(visibleInputs(ins, new Set(), { dragType: "any" }).hidden).toEqual([]);
  });
  it("espanso mostra tutto", () => {
    expect(visibleInputs(ins, new Set(), { expanded: true }).shown).toHaveLength(4);
  });
});

describe("stepPositions", () => {
  it("distribuisce gli archi che entrano nello stesso nodo nell'ordine degli ingressi", () => {
    const es = [
      { id: "c", target: "t", targetHandle: "findings_c" },
      { id: "a", target: "t", targetHandle: "findings" },
      { id: "b", target: "t", targetHandle: "findings_b" },
      { id: "solo", target: "u", targetHandle: "x" },
    ];
    const m = stepPositions(es, (t) => (t === "t" ? ["findings", "findings_b", "findings_c"] : ["x"]));
    expect(m.get("a")).toBeCloseTo(0.3);
    expect(m.get("b")).toBeCloseTo(0.5);
    expect(m.get("c")).toBeCloseTo(0.7);
    expect(m.get("solo")).toBe(0.5);
  });
});

const nr = (p: Partial<NodeRun>): NodeRun => ({ node_id: 1, status: "SUCCESS", ...p });

describe("esito del run", () => {
  it("conta i finding per gravità su tutti i giri", () => {
    const giri = [
      nr({ output: { data: { findings: [{ severity: "high" }, { severity: "low" }, { severity: "strana" }] } } }),
      nr({ output: { data: { findings: [{ severity: "high" }] } } }),
    ];
    const c = findingCounts(giri)!;
    expect(c).toEqual({ critical: 0, high: 2, medium: 0, low: 1, info: 1 });
    expect(nonZero(c)).toEqual([
      ["high", 2],
      ["low", 1],
      ["info", 1],
    ]);
  });
  it("null se il nodo non ha un'uscita findings", () => {
    expect(findingCounts([nr({ output: { data: { report: "x" } } }), nr({ output: "testo" })])).toBeNull();
  });
  it("somma le durate misurate", () => {
    expect(totalDuration([nr({ duration_ms: 200 }), nr({ duration_ms: 300 }), nr({})])).toBe(500);
    expect(totalDuration([nr({})])).toBeUndefined();
    expect(formatDuration(850)).toBe("850 ms");
    expect(formatDuration(4200)).toBe("4,2 s");
    expect(formatDuration(125000)).toBe("2 min 5 s");
  });
  it("classifica gli archi", () => {
    const src = { status: "SUCCESS" as const, giri: [nr({ output: { data: { findings: [], result: null } } })] };
    const ok = { status: "SUCCESS" as const, giri: [] };
    expect(edgeOutcome("findings", src, ok)).toBe("carried");
    expect(edgeOutcome("result", src, ok)).toBeNull();
    expect(edgeOutcome("findings", src, { status: "SKIPPED", giri: [] })).toBe("skipped");
    expect(edgeOutcome("findings", undefined, undefined)).toBeNull();
    const loop = { status: "SUCCESS" as const, giri: [nr({ output: { items: [1, 2], items_port: "item" } })] };
    expect(edgeOutcome("item", loop, ok)).toBe("carried");
  });
  it("ricava i conteggi esatti da quelli cumulativi", () => {
    expect(countsFromCumulative({ critical: 1, high: 3, medium: 3, low: 6, info: 10 })).toEqual({ critical: 1, high: 2, medium: 0, low: 3, info: 4 });
  });
});

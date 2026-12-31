import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin, Port } from "@/api/types";
import {
  OTHER,
  RECENT_KEY,
  RECENT_MAX,
  categoryOf,
  compatiblePlugins,
  groupByCategory,
  isBuiltin,
  loadRecent,
  parseRecent,
  pushRecent,
  rememberRecent,
  resolveRecent,
  searchPlugins,
  searchScore,
} from "./catalog";

const plug = (id: string, category: string, name: string, extra: { description?: string; inputs?: Port[]; runtime?: string } = {}): Plugin => ({
  id,
  name: id,
  runtime: extra.runtime ?? "subprocess",
  manifest: { name, version: "1", category, description: extra.description, inputs: extra.inputs, ui: { type: "text" } },
});

const nmap = plug("nmap@1", "scan", "Nmap", { description: "Scansione delle porte TCP", inputs: [{ name: "targets", type: "targets", required: true }] });
const ping = plug("ping@1", "healthcheck", "Ping", { description: "Verifica che l'host risponda" });
const slack = plug("slack@1", "alert", "Slack", { description: "Invia un messaggio sul canale", inputs: [{ name: "report", type: "report" }] });
const filter = plug("filter@builtin", "transform", "Filter", { description: "Filtra le righe", inputs: [{ name: "in", type: "any" }] });
const agent = plug("agent@builtin", "llm", "Agente", { runtime: "builtin", inputs: [{ name: "context", type: "any" }, { name: "report", type: "report" }] });
const weird = plug("x@1", "boh", "Strano");
const nameless = plug("y@1", "", "Senza categoria");
const all = [slack, nmap, ping, filter, agent, weird, nameless];

describe("categoryOf / groupByCategory", () => {
  it("le categorie sconosciute o vuote vanno in altro", () => {
    expect(categoryOf(weird)).toBe(OTHER);
    expect(categoryOf(nameless)).toBe(OTHER);
    expect(categoryOf(agent)).toBe("llm");
  });
  it("mostra solo le tipologie presenti, nell'ordine stabilito, con altro in fondo", () => {
    const g = groupByCategory(all);
    expect(g.map((x) => x.key)).toEqual(["scan", "healthcheck", "transform", "llm", "alert", OTHER]);
    expect(g.find((x) => x.key === OTHER)!.plugins.map((p) => p.id)).toEqual(["y@1", "x@1"]);
    expect(g[0].info.labelKey).toBe("cat.scan.label");
  });
  it("nessun plugin, nessuna tipologia", () => {
    expect(groupByCategory([])).toEqual([]);
  });
});

describe("ricerca", () => {
  it("query vuota: tutti, ordinati per tipologia", () => {
    expect(searchPlugins(all, "  ").map((p) => p.id)[0]).toBe("nmap@1");
    expect(searchPlugins(all, "")).toHaveLength(all.length);
  });
  it("il nome pesa più della descrizione", () => {
    const a = plug("a@1", "scan", "Porte aperte");
    const b = plug("b@1", "scan", "Altro", { description: "elenca le porte" });
    expect(searchPlugins([b, a], "porte").map((p) => p.id)).toEqual(["a@1", "b@1"]);
    expect(searchScore(a, "porte")).toBeGreaterThan(searchScore(b, "porte"));
  });
  it("cerca anche per ID, tipologia e descrizione, senza maiuscole", () => {
    expect(searchPlugins(all, "BUILTIN").map((p) => p.id).sort()).toEqual(["agent@builtin", "filter@builtin"]);
    expect(searchPlugins(all, "notifiche").map((p) => p.id)).toEqual(["slack@1"]);
    expect(searchPlugins(all, "messaggio").map((p) => p.id)).toEqual(["slack@1"]);
  });
  it("ogni parola deve corrispondere", () => {
    expect(searchPlugins(all, "nmap tcp").map((p) => p.id)).toEqual(["nmap@1"]);
    expect(searchPlugins(all, "nmap slack")).toEqual([]);
  });
  it("corrispondenza esatta prima del prefisso", () => {
    const a = plug("a@1", "scan", "Nmap scripts");
    expect(searchPlugins([a, nmap], "nmap").map((p) => p.id)).toEqual(["nmap@1", "a@1"]);
  });
});

describe("compatiblePlugins", () => {
  it("tiene solo chi può ricevere il tipo, col primo ingresso adatto", () => {
    const c = compatiblePlugins(all, "report");
    expect(c.map((x) => x.plugin.id)).toEqual(["agent@builtin", "slack@1", "filter@builtin"]);
    // L'agente ha un ingresso any e uno report: si preferisce quello esatto.
    expect(c[0].input?.name).toBe("report");
    expect(c[2].input?.name).toBe("in");
  });
  it("un tipo che nessuno accetta lascia solo i nodi any", () => {
    expect(compatiblePlugins(all, "portlist").map((x) => x.plugin.id)).toEqual(["filter@builtin", "agent@builtin"]);
  });
  it("un'uscita any si collega a qualunque ingresso", () => {
    expect(compatiblePlugins(all, "any").map((x) => x.plugin.id)).toContain("nmap@1");
  });
});

describe("usati di recente", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("parseRecent scarta contenuti malformati", () => {
    expect(parseRecent("")).toEqual([]);
    expect(parseRecent("{rotto")).toEqual([]);
    expect(parseRecent('{"a":1}')).toEqual([]);
    expect(parseRecent('["a", 3, "", "b", "a"]')).toEqual(["a", "b"]);
  });
  it("pushRecent mette in testa senza duplicati e taglia", () => {
    expect(pushRecent(["a", "b", "c"], "b")).toEqual(["b", "a", "c"]);
    expect(pushRecent(["a", "b"], "c", 2)).toEqual(["c", "a"]);
    const lots = Array.from({ length: 10 }, (_, i) => `p${i}`);
    expect(pushRecent(lots, "z")).toHaveLength(RECENT_MAX);
  });
  it("resolveRecent ignora i plugin non più installati", () => {
    expect(resolveRecent(["gone", "ping@1", "nmap@1"], all).map((p) => p.id)).toEqual(["ping@1", "nmap@1"]);
  });
  it("salva e rilegge da localStorage", () => {
    const mem = new Map<string, string>();
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (k: string) => mem.get(k) ?? null,
        setItem: (k: string, v: string) => void mem.set(k, v),
        removeItem: (k: string) => void mem.delete(k),
      },
    });
    rememberRecent("a");
    rememberRecent("b");
    expect(rememberRecent("a")).toEqual(["a", "b"]);
    expect(JSON.parse(mem.get(RECENT_KEY)!)).toEqual(["a", "b"]);
    expect(loadRecent()).toEqual(["a", "b"]);
  });
  it("funziona anche se localStorage lancia", () => {
    vi.stubGlobal("window", {
      get localStorage(): Storage {
        throw new Error("bloccato");
      },
    });
    expect(loadRecent()).toEqual([]);
    expect(rememberRecent("a")).toEqual(["a"]);
  });
});

describe("isBuiltin", () => {
  it("riconosce i plugin integrati", () => {
    expect(isBuiltin(agent)).toBe(true);
    expect(isBuiltin(filter)).toBe(true);
    expect(isBuiltin(nmap)).toBe(false);
  });
});

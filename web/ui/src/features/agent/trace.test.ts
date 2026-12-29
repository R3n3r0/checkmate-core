import { describe, expect, it } from "vitest";
import type { Plugin } from "@/api/types";
import { fieldKind, pluginChoices, toggleItem } from "@/features/schema/schema";
import { asAgentTrace, shortDuration, stepDeniedByPolicy, stoppedLabel } from "./trace";

describe("asAgentTrace", () => {
  it("legge la traccia e riempie i campi mancanti", () => {
    const tr = asAgentTrace({
      stopped: "max_steps",
      steps: [{ tool: "tls-check@subprocess", status: "rifiutato", error: "fuori perimetro", args: { host: "169.254.169.254" } }, "spazzatura"],
      coverage: { complete: false, missing: ["dns-mail@subprocess → example.com"] },
    });
    expect(tr).not.toBeNull();
    expect(tr!.steps).toHaveLength(1);
    expect(tr!.steps[0]).toMatchObject({ n: 1, tool: "tls-check@subprocess", status: "rifiutato", duration_ms: 0 });
    expect(tr!.coverage.missing).toEqual(["dns-mail@subprocess → example.com"]);
    expect(tr!.model_calls).toBe(0);
  });
  it("legge la decisione della policy di ogni passo", () => {
    const tr = asAgentTrace({
      steps: [
        { tool: "a", status: "ok", policy: { esito: "consenti", regola: "compatibilita", motivo: "m" } },
        { tool: "b", status: "rifiutato", policy: { esito: "nega", regola: "env:PLUGIN_SECRET_TEAMS:S", motivo: "no" } },
        { tool: "c", status: "rifiutato", error: "fuori perimetro" },
        { tool: "d", status: "ok", policy: { esito: "boh" } },
      ],
    });
    expect(tr!.steps[0].policy).toEqual({ esito: "consenti", regola: "compatibilita", motivo: "m" });
    expect(tr!.steps.map(stepDeniedByPolicy)).toEqual([false, true, false, false]);
    expect(tr!.steps[3].policy).toBeUndefined();
  });
  it("tiene solo_registra solo quando è vero", () => {
    const tr = asAgentTrace({
      steps: [
        { tool: "a", status: "ok", policy: { esito: "consenti", regola: "bersagli:web", motivo: "fuori", solo_registra: true } },
        { tool: "b", status: "ok", policy: { esito: "consenti", regola: "compatibilita", motivo: "m", solo_registra: "si" } },
      ],
    });
    expect(tr!.steps[0].policy).toEqual({ esito: "consenti", regola: "bersagli:web", motivo: "fuori", solo_registra: true });
    expect(tr!.steps[1].policy).not.toHaveProperty("solo_registra");
    // Partita in sola registrazione: non è un rifiuto della policy.
    expect(tr!.steps.map(stepDeniedByPolicy)).toEqual([false, false]);
  });
  it("rifiuta ciò che non è una traccia", () => {
    expect(asAgentTrace(null)).toBeNull();
    expect(asAgentTrace({ report: "x" })).toBeNull();
    expect(asAgentTrace("testo")).toBeNull();
  });
  it("etichette e durate", () => {
    expect(stoppedLabel("timeout")).toBe("fermato: timeout");
    expect(shortDuration(850)).toBe("850 ms");
    expect(shortDuration(12300)).toBe("12.3 s");
    expect(shortDuration(125000)).toBe("2 min 5 s");
  });
});

const plugin = (id: string, category: string, runtime = "subprocess"): Plugin => ({
  id,
  name: id.split("@")[0],
  runtime,
  manifest: { name: id.split("@")[0], version: "0.1.0", category, ui: { type: "json" } },
});

describe("plugin-multiselect", () => {
  const p = { type: "array" as const, items: { type: "string" }, "x-ui": "plugin-multiselect", "x-ui-categories": ["scan", "webappscan"] };
  it("è un campo a sé", () => {
    expect(fieldKind(p)).toBe("plugins");
    expect(fieldKind({ type: "array", items: { type: "string" } })).toBe("array");
  });
  it("propone solo le categorie ammesse, senza i nodi built-in, in ordine", () => {
    const all = [plugin("tls-check@subprocess", "scan"), plugin("notify@subprocess", "alert"), plugin("agent@builtin", "llm", "builtin"), plugin("http-headers@subprocess", "webappscan")];
    expect(pluginChoices(all, p).map((x) => x.id)).toEqual(["http-headers@subprocess", "tls-check@subprocess"]);
    expect(pluginChoices(all, { type: "array", "x-ui": "plugin-multiselect" }).map((x) => x.id)).not.toContain("agent@builtin");
  });
  it("toggleItem non duplica", () => {
    expect(toggleItem(["a"], "a", true)).toEqual(["a"]);
    expect(toggleItem(["a", "b"], "a", false)).toEqual(["b"]);
    expect(toggleItem([], "c", true)).toEqual(["c"]);
  });
});

import { describe, expect, it } from "vitest";
import { asPlan } from "./plan";

describe("asPlan", () => {
  it("legge un piano con task recon e offensivi", () => {
    const p = asPlan({
      ingaggio_id: 42,
      ingaggio_versione: 3,
      objective: "valuta l'esposizione",
      perimetro: ["example.com", "*.example.com"],
      model: "gpt-4o-mini",
      compiti: [
        { n: 1, tipo: "recon", strumento: "tls-check@subprocess", nodo: "agent@builtin", obiettivo: "verifica TLS", bersaglio: "example.com", da_gated: false },
        {
          n: 2,
          tipo: "offensivo",
          strumento: "mcp-audit@subprocess",
          nodo: "mcp-audit@subprocess",
          obiettivo: "audit MCP",
          bersaglio: "www.example.com",
          da_gated: true,
          policy: { esito: "approvazione", regola: "db:9", motivo: "richiede approvazione" },
        },
      ],
      recon: 1,
      offensivi: 1,
      generate_calls: 1,
    });
    expect(p).not.toBeNull();
    expect(p!.ingaggio_id).toBe(42);
    expect(p!.compiti).toHaveLength(2);
    expect(p!.compiti[0].da_gated).toBe(false);
    expect(p!.compiti[1].da_gated).toBe(true);
    expect(p!.compiti[1].policy?.esito).toBe("approvazione");
    expect(p!.generate_calls).toBe(1);
  });

  it("torna null per valori senza la forma attesa", () => {
    expect(asPlan(null)).toBeNull();
    expect(asPlan({ report: "x" })).toBeNull();
    expect(asPlan("testo")).toBeNull();
    expect(asPlan({ compiti: "non-un-array" })).toBeNull();
  });

  it("scarta policy con esito non valido e task non oggetto", () => {
    const p = asPlan({
      compiti: [
        "non-un-oggetto",
        { n: 1, strumento: "x@subprocess", obiettivo: "y", policy: { esito: "boh" } },
      ],
    });
    expect(p).not.toBeNull();
    expect(p!.compiti).toHaveLength(1);
    expect(p!.compiti[0].policy).toBeUndefined();
    // tipo di default quando manca
    expect(p!.compiti[0].tipo).toBe("recon");
  });
});

import { describe, expect, it } from "vitest";
import { blockedNodes, blockedTitle, decisionTone, decisionView } from "./policy";

describe("blockedNodes", () => {
  const preview = {
    workflow_id: 1,
    origine: "manuale",
    items: [
      { node_id: 1, node_name: "scan", plugin_id: "fd-scan@so", esito: "nega" as const, regola: "db:3", motivo: "previsione…: la regola nega intrusive" },
      { node_id: 2, node_name: "report", plugin_id: "report@so", esito: "consenti" as const, regola: "", motivo: "" },
      { node_id: 3, node_name: "ask", plugin_id: "x@so", esito: "approvazione" as const, regola: "db:4", motivo: "m" },
      { node_id: 4, node_name: "nmap", plugin_id: "nmap@so", esito: "consenti" as const, regola: "bersagli:web", motivo: "10.9.0.1 fuori dagli ambiti", solo_registra: true },
    ],
  };

  it("tiene solo i nodi che verrebbero fermati, anche in applica, per chiave del canvas", () => {
    const m = blockedNodes(preview);
    expect([...m.keys()]).toEqual(["n1", "n3", "n4"]);
    expect(m.get("n1")?.regola).toBe("db:3");
  });

  it("niente previsione, nessuna spia", () => {
    expect(blockedNodes(undefined).size).toBe(0);
    expect(blockedNodes({ ...preview, items: null as unknown as [] }).size).toBe(0);
  });

  it("il titolo dice esito, regola e motivo", () => {
    expect(blockedTitle(preview.items[0])).toBe("La policy negherebbe questo nodo (regola db:3)\nprevisione…: la regola nega intrusive");
    expect(blockedTitle(preview.items[2])).toMatch(/^Chiederebbe un'approvazione \(regola db:4\)/);
    expect(blockedTitle(preview.items[3])).toBe("In «solo registra» parte, ma in «applica» la policy lo negherebbe (regola bersagli:web)\n10.9.0.1 fuori dagli ambiti");
  });
});

describe("decisioni", () => {
  it("solo_registra è «avrebbe negato», distinto da consenti e da nega", () => {
    expect(decisionTone({ esito: "consenti" })).toBe("consenti");
    expect(decisionTone({ esito: "consenti", solo_registra: true })).toBe("avrebbe-negato");
    expect(decisionTone({ esito: "nega" })).toBe("nega");
    expect(decisionTone({ esito: "approvazione" })).toBe("approvazione");
    expect(decisionView({ esito: "consenti" })).toEqual({ tone: "consenti", label: "consentito", showMotivo: false });
    expect(decisionView({ esito: "consenti", solo_registra: true })).toEqual({ tone: "avrebbe-negato", label: "avrebbe negato (solo registra)", showMotivo: true });
    expect(decisionView({ esito: "nega" })).toEqual({ tone: "nega", label: "negato", showMotivo: true });
  });
});

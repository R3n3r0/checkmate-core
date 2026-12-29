import { describe, expect, it } from "vitest";
import { exportFileName, parseImport } from "./playbook";
import { WORKFLOW_EXPORT_FORMAT } from "@/api/types";

const ok = { format: WORKFLOW_EXPORT_FORMAT, name: "Web esterno", params: [{ name: "host", type: "string" }], nodes: [{ key: "n1", name: "h", plugin_id: "http-headers@subprocess", pos_x: 0, pos_y: 0 }], edges: [] };

describe("parseImport", () => {
  it("accetta un file esportato", () => {
    const r = parseImport(JSON.stringify(ok));
    expect(r.error).toBeUndefined();
    expect(r.value?.name).toBe("Web esterno");
    expect(r.value?.nodes).toHaveLength(1);
  });
  it("completa le liste mancanti", () => {
    const r = parseImport(JSON.stringify({ ...ok, params: null, edges: undefined }));
    expect(r.value?.params).toEqual([]);
    expect(r.value?.edges).toEqual([]);
  });
  it("rifiuta JSON rotto, altri formati, senza nome o senza nodi", () => {
    expect(parseImport("{").error).toMatch(/JSON/);
    expect(parseImport("[]").error).toBeDefined();
    expect(parseImport(JSON.stringify({ ...ok, format: "n8n" })).error).toMatch(/Formato/);
    expect(parseImport(JSON.stringify({ ...ok, name: " " })).error).toMatch(/nome/);
    expect(parseImport(JSON.stringify({ ...ok, nodes: [] })).error).toMatch(/nodi/);
  });
});

describe("exportFileName", () => {
  it("nome sicuro", () => {
    expect(exportFileName("Web esterno")).toBe("web-esterno.workflow.json");
    expect(exportFileName("Città/../è")).toBe("citta-..-e.workflow.json");
    expect(exportFileName("")).toBe("workflow.workflow.json");
  });
});

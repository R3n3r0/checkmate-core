import { describe, expect, it } from "vitest";
import type { Plugin } from "@/api/types";
import { classifyHref, findByName, prettyJSON, schemaRows } from "./docs";

describe("classifyHref", () => {
  it("http e https diventano link esterni", () => {
    expect(classifyHref("https://example.com/a?b=1")).toEqual({ kind: "external", href: "https://example.com/a?b=1" });
    expect(classifyHref("HTTP://example.com")).toEqual({ kind: "external", href: "http://example.com/" });
  });
  it("i link fra schede aprono il plugin", () => {
    expect(classifyHref("tls-check.md")).toEqual({ kind: "card", name: "tls-check" });
    expect(classifyHref("./nmap-scan.md#config")).toEqual({ kind: "card", name: "nmap-scan" });
  });
  it("tutto il resto resta testo", () => {
    for (const h of ["javascript:alert(1)", "JaVaScRiPt:x", "data:text/html,x", "mailto:a@b.it", "../PLUGINS.md", "/etc/passwd", "#sezione", "", undefined, "https://"]) {
      expect(classifyHref(h).kind, String(h)).toBe("none");
    }
  });
});

describe("schemaRows", () => {
  it("obbligatori prima, tipi di array ed enum, default e intervalli", () => {
    const rows = schemaRows({
      type: "object",
      required: ["host"],
      properties: {
        port: { type: "integer", default: 443, minimum: 1, maximum: 65535 },
        host: { type: "string", description: "Host da controllare" },
        tags: { type: "array", items: { type: "string" }, default: ["a"] },
        mode: { type: "string", enum: ["quick", "full"] },
      },
    });
    expect(rows.map((r) => r.name)).toEqual(["host", "port", "tags", "mode"]);
    expect(rows[0]).toMatchObject({ required: true, type: "string", def: "", description: "Host da controllare" });
    expect(rows[1]).toMatchObject({ type: "integer (1–65535)", def: "443" });
    expect(rows[2]).toMatchObject({ type: "string[]", def: '["a"]' });
    expect(rows[3].type).toBe("string: quick | full");
  });
  it("senza schema nessuna riga", () => {
    expect(schemaRows(undefined)).toEqual([]);
  });
});

describe("findByName / prettyJSON", () => {
  const p = (id: string, name: string): Plugin => ({ id, name, runtime: "subprocess", manifest: { name, version: "1", category: "scan", ui: { type: "text" } } });
  it("trova per nome di manifest, senza maiuscole", () => {
    expect(findByName([p("a@1", "tls-check"), p("b@1", "nmap-scan")], "NMAP-scan")?.id).toBe("b@1");
    expect(findByName([], "x")).toBeUndefined();
  });
  it("formatta la config", () => {
    expect(prettyJSON({ a: 1 })).toBe('{\n  "a": 1\n}');
    expect(prettyJSON(undefined)).toBe("{}");
  });
});

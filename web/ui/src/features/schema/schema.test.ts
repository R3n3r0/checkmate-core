import { describe, expect, it } from "vitest";
import type { JSONSchema } from "@/api/types";
import { coerceEnum, fieldKind, missingRequiredFields, parseList, parseNumber, schemaDefaults } from "./schema";

const schema: JSONSchema = {
  type: "object",
  properties: {
    host: { type: "string", title: "Host" },
    ports: { type: "array", items: { type: "integer" } },
    to: { type: "array", items: { type: "string" } },
    timeout_ms: { type: "integer", default: 800 },
    dry_run: { type: "boolean", default: true },
    mode: { type: "string", enum: ["iterate", "table"], default: "iterate" },
    tags: { type: "array", items: { type: "string" }, default: ["a"] },
    text: { type: "string", format: "textarea" },
  },
  required: ["host", "ports"],
};

describe("schemaDefaults", () => {
  it("prende i default dichiarati e lascia assenti gli altri campi", () => {
    expect(schemaDefaults(schema)).toEqual({ timeout_ms: 800, dry_run: true, mode: "iterate", tags: ["a"] });
  });
  it("i valori già presenti vincono sui default", () => {
    expect(schemaDefaults(schema, { timeout_ms: 300, host: "10.0.0.1", dry_run: false })).toEqual({
      timeout_ms: 300,
      host: "10.0.0.1",
      dry_run: false,
      mode: "iterate",
      tags: ["a"],
    });
  });
  it("i default di tipo oggetto sono copiati, non condivisi", () => {
    const a = schemaDefaults(schema);
    (a.tags as string[]).push("b");
    expect(schemaDefaults(schema).tags).toEqual(["a"]);
  });
  it("schema assente o vuoto dà un oggetto vuoto", () => {
    expect(schemaDefaults(undefined)).toEqual({});
    expect(schemaDefaults({ type: "object" })).toEqual({});
  });
});

describe("fieldKind", () => {
  it("riconosce i tipi di campo", () => {
    const p = schema.properties!;
    expect(fieldKind(p.host)).toBe("string");
    expect(fieldKind(p.ports)).toBe("array");
    expect(fieldKind(p.timeout_ms)).toBe("integer");
    expect(fieldKind(p.dry_run)).toBe("boolean");
    expect(fieldKind(p.mode)).toBe("enum");
    expect(fieldKind(p.text)).toBe("textarea");
    expect(fieldKind({ type: "number" })).toBe("number");
  });
});

describe("conversioni dei campi", () => {
  it("parseList rispetta il tipo degli elementi", () => {
    expect(parseList("22, 80,  ,443", true)).toEqual([22, 80, 443]);
    expect(parseList("22, x", true)).toEqual([22]);
    expect(parseList("ops@esempio.it, soc@esempio.it", false)).toEqual(["ops@esempio.it", "soc@esempio.it"]);
  });
  it("parseNumber: vuoto è non impostato, gli interi si troncano", () => {
    expect(parseNumber("", true)).toBeUndefined();
    expect(parseNumber("12.7", true)).toBe(12);
    expect(parseNumber("12.7", false)).toBe(12.7);
    expect(parseNumber("abc", false)).toBeUndefined();
  });
  it("coerceEnum torna al tipo dell'enum", () => {
    expect(coerceEnum({ enum: [1, 2, 3] }, "2")).toBe(2);
    expect(coerceEnum({ enum: ["a"] }, "a")).toBe("a");
    expect(coerceEnum({ enum: ["a"] }, "")).toBeUndefined();
  });
  it("missingRequiredFields considera vuoti stringa e liste vuote", () => {
    expect(missingRequiredFields(schema, { host: "", ports: [] })).toEqual(["host", "ports"]);
    expect(missingRequiredFields(schema, { host: "h", ports: [22] })).toEqual([]);
  });
});

import { describe, expect, it } from "vitest";
import type { WorkflowParam } from "@/api/types";
import { formatParams, newParam, paramDefsError, paramRefsError, paramForm, paramRefs, readParamForm, resolveParams, splitList, undeclaredRefs } from "./params";

const defs: WorkflowParam[] = [
  { name: "domain", type: "string", required: true },
  { name: "ports", type: "list", default: ["80", "443"] },
  { name: "note", type: "string" },
];

describe("parametri", () => {
  it("trova i segnaposto nelle config", () => {
    expect(paramRefs({ a: "{{params.domain}}", b: ["https://{{ params.domain }}/x", "{{params.ports}}"] })).toEqual(["domain", "ports"]);
    expect(undeclaredRefs(defs, [{ a: "{{params.manca}}" }, {}])).toEqual(["manca"]);
    expect(paramRefsError(defs, [{ a: "{{params.domain}}" }])).toBeUndefined();
    expect(paramRefsError(defs, [{ a: "{{params.}}" }])).toMatch(/senza nome/);
    expect(paramRefsError(defs, [{ a: "{{params.manca}}" }])).toMatch(/params\.manca/);
  });

  it("valida le definizioni", () => {
    expect(paramDefsError(defs)).toBeUndefined();
    expect(paramDefsError([{ name: "Domain", type: "string" }])).toMatch(/minuscolo/);
    expect(paramDefsError([{ name: "a", type: "string" }, { name: "a", type: "list" }])).toMatch(/ripetuto/);
    expect(newParam([{ name: "param2", type: "string" }]).name).toBe("param3");
  });

  it("legge il modulo", () => {
    const form = paramForm(defs);
    expect(form).toEqual({ domain: "", ports: "80\n443", note: "" });
    expect(readParamForm(defs, form).errors).toEqual({ domain: "Obbligatorio" });
    const r = readParamForm(defs, { domain: " a.example ", ports: "22, 80\n22\n", note: "" });
    expect(r).toEqual({ values: { domain: "a.example", ports: ["22", "80"] }, errors: {} });
    // Il parametro dell'asset non si chiede; un trigger usa i default al run.
    expect(readParamForm(defs, {}, { skip: ["domain"], withDefaults: true }).errors).toEqual({});
    expect(splitList("a,,b\n a ")).toEqual(["a", "b"]);
  });

  it("precompila con i valori di un trigger", () => {
    expect(paramForm(defs, { domain: "x.example" })).toEqual({ domain: "x.example", ports: "", note: "" });
  });

  it("formatta i valori", () => {
    expect(formatParams({ ports: ["80", "443"], domain: "chess-set.eu" })).toBe("domain=chess-set.eu · ports=80,443");
    expect(formatParams(undefined)).toBe("");
  });

  it("risolve come il server", () => {
    expect(resolveParams(defs, { domain: "a" })).toEqual({ values: { domain: "a", ports: ["80", "443"] } });
    expect(resolveParams(defs, {}).error).toMatch(/obbligatorio/);
    expect(resolveParams(defs, { domain: "a", x: "1" }).error).toMatch(/non ha il parametro/);
  });
});

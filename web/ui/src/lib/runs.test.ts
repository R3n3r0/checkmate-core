import { describe, expect, it } from "vitest";
import type { RunFinding, RunSummary } from "@/api/types";
import { compareFindings, digestOf, filterFindings, hostOf, orderPair, previousRun, sameParams, sortFindings } from "./runs";

const run = (id: number, extra: Partial<RunSummary> = {}): RunSummary => ({ id, workflow_id: 1, status: "SUCCESS", started_at: "2026-11-01T00:00:00Z", ...extra });
const f = (fingerprint: string, severity: RunFinding["severity"], extra: Partial<RunFinding> = {}): RunFinding => ({
  fingerprint,
  severity,
  title: fingerprint,
  asset: `https://${fingerprint}.example/`,
  kind: "prova",
  ...extra,
});

describe("esecuzioni", () => {
  it("sameParams ignora l'ordine delle chiavi", () => {
    expect(sameParams({ a: "1", b: ["x"] }, { b: ["x"], a: "1" })).toBe(true);
    expect(sameParams(undefined, {})).toBe(true);
    expect(sameParams({ a: "1" }, { a: "2" })).toBe(false);
  });

  it("previousRun preferisce lo stesso bersaglio, concluso e con l'output", () => {
    const runs = [
      run(10, { params: { host: "a" } }),
      run(9, { params: { host: "b" } }),
      run(8, { params: { host: "a" }, status: "RUNNING" }),
      run(7, { params: { host: "a" }, output_pruned: true }),
      run(6, { params: { host: "a" }, status: "FAILED" }),
    ];
    expect(previousRun(runs, { id: 10, params: { host: "a" } })?.id).toBe(6);
    expect(previousRun(runs, { id: 10, params: { host: "z" } })?.id).toBe(9);
    expect(previousRun(runs, { id: 6, params: { host: "a" } })).toBeUndefined();
  });

  it("orderPair mette prima il più vecchio", () => {
    expect(orderPair(9, 4)).toEqual({ base: 4, target: 9 });
    expect(orderPair(4, 9)).toEqual({ base: 4, target: 9 });
  });

  it("compareFindings come il server", () => {
    const c = compareFindings([f("a", "low"), f("b", "high"), f("c", "info")], [f("b", "critical"), f("c", "info"), f("d", "medium")]);
    expect(c.added.map((x) => x.fingerprint)).toEqual(["d"]);
    expect(c.removed.map((x) => x.fingerprint)).toEqual(["a"]);
    expect(c.changed).toHaveLength(1);
    expect(c.changed[0].before.severity).toBe("high");
    expect(c.changed[0].after.severity).toBe("critical");
    expect(c.unchanged).toBe(1);
  });

  it("sortFindings e filterFindings", () => {
    const fs = sortFindings([f("b", "low"), f("a", "critical"), f("c", "low", { asset: "a.example" })]);
    expect(fs.map((x) => x.fingerprint)).toEqual(["a", "c", "b"]);
    expect(filterFindings(fs, "low", "").map((x) => x.fingerprint)).toEqual(["c", "b"]);
    expect(filterFindings(fs, "", "A.EXAMPLE").map((x) => x.fingerprint)).toEqual(["a", "c"]);
  });

  it("digestOf e hostOf", () => {
    const d = digestOf([f("a", "high"), f("b", "high", { asset: "https://a.example:8443/x" }), f("c", "info", { asset: "[::1]:22" })], { assets_discovered: 2 });
    expect(d.findings).toBe(3);
    expect(d.by_severity.high).toBe(2);
    expect(d.host_count).toBe(2);
    expect(d.hosts[0]).toBe("a.example");
    expect(d.assets_discovered).toBe(2);
    expect(hostOf("https://Web.Example/x?y")).toBe("web.example");
    expect(hostOf("10.0.0.1:22")).toBe("10.0.0.1");
  });
});

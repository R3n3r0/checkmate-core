import { describe, expect, it } from "vitest";
import {
  CRITICALITIES,
  NO_VALUE,
  assetFacets,
  assetFormError,
  compareAssetRows,
  criticalityRank,
  filterAssetRows,
  isCriticality,
  mergeAssetRows,
  countDiscovered,
  statusRequest,
  normalizeOwner,
  parseTags,
} from "./assets";
import { exportPath } from "@/api/endpoints";
import { normDashboard } from "@/api/normalize";
import type { AssetMeta, DashboardSummary, HostSummary } from "@/api/types";

const meta = (p: Partial<AssetMeta> & { host: string }): AssetMeta => ({
  id: 1,
  owner: "",
  tags: [],
  criticality: "",
  notes: "",
  updated_by: "",
  status: "confirmed",
  created_at: "2026-11-01T00:00:00Z",
  updated_at: "2026-11-02T00:00:00Z",
  open: 0,
  max_severity: "",
  ...p,
});

const host = (p: Partial<HostSummary> & { host: string }): HostSummary => ({
  open: 1,
  max_severity: "low",
  by_severity: { critical: 0, high: 0, medium: 0, low: 1, info: 0 },
  endpoints: [p.host],
  endpoints_total: 1,
  last_seen: "2026-11-20T00:00:00Z",
  ...p,
});

describe("criticità", () => {
  it("rango come il server, 0 se non assegnata", () => {
    expect(CRITICALITIES.map(criticalityRank)).toEqual([4, 3, 2, 1]);
    expect(criticalityRank("")).toBe(0);
    expect(criticalityRank("urgente")).toBe(0);
    expect(isCriticality("high")).toBe(true);
    expect(isCriticality("")).toBe(false);
    expect(isCriticality(NO_VALUE)).toBe(false);
  });
});

describe("parseTags", () => {
  it("minuscoli, senza doppioni, separati da virgole o spazi", () => {
    expect(parseTags(" DMZ, pci  dmz,env:prod ,, ")).toEqual({ tags: ["dmz", "pci", "env:prod"], invalid: [] });
  });
  it("segnala quelli che il server rifiuterebbe", () => {
    expect(parseTags("ok, -no, %x, è").invalid).toEqual(["-no", "%x", "è"]);
    expect(parseTags("a".repeat(51)).invalid).toHaveLength(1);
  });
});

describe("assetFormError", () => {
  const ok = { host: "10.0.0.1", owner: "Team  Rete", tags: "dmz", notes: "" };
  it("accetta un form valido", () => {
    expect(assetFormError(ok)).toBeUndefined();
    expect(normalizeOwner("  Team \n  Rete ")).toBe("Team Rete");
  });
  it.each([
    [{ host: " " }, "host"],
    [{ owner: "-" }, "proprietario"],
    [{ owner: "x".repeat(201) }, "Proprietario troppo lungo"],
    [{ tags: "a,b c,-x" }, "Tag non valido: -x"],
    [{ tags: Array.from({ length: 21 }, (_, i) => `t${i}`).join(",") }, "20 tag"],
    [{ notes: "é".repeat(4001) }, "Note troppo lunghe"],
  ])("%o → %s", (patch, want) => {
    expect(assetFormError({ ...ok, ...patch })).toContain(want);
  });
});

describe("mergeAssetRows", () => {
  const hosts = [
    host({ host: "10.0.0.2", open: 3, max_severity: "critical" }),
    host({ host: "10.0.0.1", open: 2, max_severity: "medium", asset_id: 7, owner: "team-a", tags: ["dmz"], criticality: "high" }),
    host({ host: "", open: 5, max_severity: "high" }),
  ];
  const assets = [
    meta({ id: 7, host: "10.0.0.1", owner: "team-a", tags: ["dmz"], criticality: "high", notes: "gw", open: 2, max_severity: "medium" }),
    meta({ id: 9, host: "10.0.9.9", owner: "team-b", criticality: "low" }),
  ];
  const rows = mergeAssetRows(hosts, assets);

  it("un host una volta sola, senza il gruppo dei finding senza host", () => {
    expect(rows.map((r) => r.host)).toEqual(["10.0.0.1", "10.0.9.9", "10.0.0.2"]);
  });
  it("metadati dagli asset, conteggi dai finding", () => {
    expect(rows[0]).toMatchObject({ id: 7, owner: "team-a", notes: "gw", open: 2, max_severity: "medium", by_severity: { low: 1 } });
    expect(rows[1]).toMatchObject({ id: 9, open: 0, max_severity: "" });
    expect(rows[2]).toMatchObject({ id: 0, owner: "", tags: [], criticality: "", open: 3 });
  });
  it("ordine: criticità, poi gravità, poi numero di finding, poi nome", () => {
    const base = { open: 1, host: "b" };
    expect(compareAssetRows({ ...base, criticality: "low", max_severity: "info" }, { ...base, criticality: "", max_severity: "critical" })).toBeLessThan(0);
    expect(compareAssetRows({ ...base, criticality: "", max_severity: "high" }, { ...base, criticality: "", max_severity: "low" })).toBeLessThan(0);
    expect(compareAssetRows({ ...base, criticality: "", max_severity: "low", open: 1 }, { ...base, criticality: "", max_severity: "low", open: 4 })).toBeGreaterThan(0);
    expect(compareAssetRows({ ...base, criticality: "", max_severity: "", host: "a" }, { ...base, criticality: "", max_severity: "", host: "b" })).toBeLessThan(0);
  });

  it("filtri come il server", () => {
    const hostsOf = (f: Parameters<typeof filterAssetRows>[1]) => filterAssetRows(rows, f).map((r) => r.host);
    expect(hostsOf({})).toHaveLength(3);
    expect(hostsOf({ tag: "dmz" })).toEqual(["10.0.0.1"]);
    expect(hostsOf({ owner: "team-b" })).toEqual(["10.0.9.9"]);
    expect(hostsOf({ owner: NO_VALUE })).toEqual(["10.0.0.2"]);
    expect(hostsOf({ criticality: "low" })).toEqual(["10.0.0.1", "10.0.9.9"]);
    expect(hostsOf({ criticality: "high" })).toEqual(["10.0.0.1"]);
    expect(hostsOf({ criticality: NO_VALUE })).toEqual(["10.0.0.2"]);
    expect(hostsOf({ search: "GW" })).toEqual(["10.0.0.1"]);
  });

  it("stato nell'inventario", () => {
    const withStatus = mergeAssetRows(hosts, [
      ...assets,
      meta({ id: 11, host: "nuovo.example", status: "discovered", source: "workflow 1 · subdomain-enum", last_seen: "2026-11-27T10:00:00Z" }),
    ]);
    const byHost = new Map(withStatus.map((r) => [r.host, r]));
    expect(byHost.get("10.0.0.1")?.status).toBe("confirmed");
    // Un host con soli finding non è nell'inventario.
    expect(byHost.get("10.0.0.2")?.status).toBe("");
    expect(byHost.get("nuovo.example")).toMatchObject({ status: "discovered", source: "workflow 1 · subdomain-enum", last_seen: "2026-11-27T10:00:00Z" });
    expect(filterAssetRows(withStatus, { status: "discovered" }).map((r) => r.host)).toEqual(["nuovo.example"]);
    expect(filterAssetRows(withStatus, { status: NO_VALUE }).map((r) => r.host)).toEqual(["10.0.0.2"]);
    expect(countDiscovered(withStatus)).toBe(1);
    // Con un server di prima degli stati un asset vale confermato.
    expect(mergeAssetRows([], [{ ...meta({ host: "x" }), status: undefined as never }])[0].status).toBe("confirmed");
  });

  it("la PUT di uno stato rimanda gli altri campi", () => {
    expect(statusRequest(rows[0], "excluded")).toEqual({ host: "10.0.0.1", owner: "team-a", tags: ["dmz"], criticality: "high", notes: "gw", status: "excluded" });
  });

  it("voci dei filtri in ordine alfabetico", () => {
    expect(assetFacets([...assets, { owner: "Alfa", tags: ["pci", "dmz"] }])).toEqual({ tags: ["dmz", "pci"], owners: ["Alfa", "team-a", "team-b"] });
  });
});

describe("filtri dei finding sui metadati", () => {
  it("export e report portano tag, proprietario e criticità", () => {
    expect(exportPath({ status: "open", tag: "dmz", owner: "Team Rete", criticality: "high", page: 2 }, "csv")).toBe(
      "/api/findings/export.csv?status=open&tag=dmz&owner=Team+Rete&criticality=high",
    );
    expect(exportPath({ owner: NO_VALUE, criticality: NO_VALUE }, "pdf")).toBe("/api/reports/findings.pdf?owner=-&criticality=-");
  });
  it("i tag della classifica non sono mai null", () => {
    const d = normDashboard({ top_assets: [{ asset: "h", open: 1, max_severity: "low", tags: null }], recent_runs: null } as unknown as DashboardSummary);
    expect(d.top_assets[0].tags).toEqual([]);
  });
});

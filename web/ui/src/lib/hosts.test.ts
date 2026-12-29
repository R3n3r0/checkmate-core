import { describe, expect, it } from "vitest";
import { NO_HOST, NO_HOST_LABEL, assetRest, endpointsLabel, groupByHost, hostFilterValue, hostLabel, hostOf, severityChips } from "./hosts";
import { MOCK_FINDINGS } from "@/api/mock";
import type { Severity } from "@/api/types";

describe("hostOf (modalità demo)", () => {
  it.each([
    ["127.0.0.1", "127.0.0.1"],
    ["http://127.0.0.1:18765", "127.0.0.1"],
    ["http://127.0.0.1:18765/", "127.0.0.1"],
    ["https://user:pw@Example.COM:8443/x?y#z", "example.com"],
    ["https://example.com./", "example.com"],
    ["http://[::1]:8080/", "::1"],
    ["[::1]:22", "::1"],
    ["10.0.0.1:22", "10.0.0.1"],
    ["web.esempio.it:443", "web.esempio.it"],
    ["Example.COM.", "example.com"],
    ["example.com/login", "example.com"],
    ["10.0.0.0/24", "10.0.0.0/24"],
    ["localhost", "localhost"],
    ["workflow", ""],
    ["CVE-2024-6387", ""],
    ["GHSA-abcd-1234-efgh", ""],
    ["OpenSSL 3.0", ""],
    ["-", ""],
    ["", ""],
    ["file:///etc/passwd", ""],
  ])("%s → %s", (asset, want) => {
    expect(hostOf(asset)).toBe(want);
  });
});

describe("assetRest", () => {
  it.each([
    ["http://127.0.0.1:18765/", "127.0.0.1", ":18765/"],
    ["http://127.0.0.1:18765", "127.0.0.1", ":18765"],
    ["https://web.esempio.it/login", "web.esempio.it", "/login"],
    ["https://user:pw@example.com:8443/", "example.com", ":8443/"],
    ["http://[::1]:8080/x", "::1", ":8080/x"],
    ["10.0.0.1:22", "10.0.0.1", ":22"],
    ["https://Example.COM./", "example.com", "/"],
    ["127.0.0.1", "127.0.0.1", ""],
    ["https://example.com", "example.com", ""],
  ])("%s sotto %s → %s", (asset, host, want) => {
    expect(assetRest(asset, host)).toBe(want);
  });
  it("null se l'host non compare o non c'è", () => {
    expect(assetRest("10.0.0.12", "10.0.0.1")).toBeNull();
    expect(assetRest("http://[2001:DB8::0:1]/", "2001:db8::1")).toBeNull();
    expect(assetRest("workflow", "")).toBeNull();
    expect(assetRest("x", null)).toBeNull();
  });
});

describe("etichette e filtri", () => {
  it("gruppo senza host", () => {
    expect(hostLabel("")).toBe(NO_HOST_LABEL);
    expect(hostLabel(null)).toBe(NO_HOST_LABEL);
    expect(hostLabel("a.b")).toBe("a.b");
    expect(hostFilterValue("")).toBe(NO_HOST);
    expect(hostFilterValue("10.0.0.1")).toBe("10.0.0.1");
    expect(endpointsLabel(3)).toBe("3 endpoint");
  });
  it("severityChips: dalla più grave, senza zeri", () => {
    expect(severityChips({ info: 2, critical: 1, medium: 0, low: 3 })).toEqual([
      { severity: "critical", n: 1 },
      { severity: "low", n: 3 },
      { severity: "info", n: 2 },
    ]);
    expect(severityChips(null)).toEqual([]);
  });
});

describe("groupByHost", () => {
  const f = (asset: string, severity: Severity, last_seen = "2026-11-01T00:00:00Z") => ({ asset, host: hostOf(asset), severity, last_seen });
  it("raggruppa per host e ordina come il server", () => {
    const g = groupByHost([
      f("127.0.0.1", "low"),
      f("http://127.0.0.1:18765", "high", "2026-11-03T00:00:00Z"),
      f("http://127.0.0.1:18765/", "medium"),
      f("http://127.0.0.1:18765/", "medium"),
      f("10.0.0.2", "high"),
      f("workflow", "critical"),
    ]);
    expect(g.map((x) => x.host)).toEqual(["", "127.0.0.1", "10.0.0.2"]);
    const local = g[1];
    expect(local.open).toBe(4);
    expect(local.max_severity).toBe("high");
    expect(local.by_severity).toEqual({ critical: 0, high: 1, medium: 2, low: 1, info: 0 });
    expect(local.endpoints).toEqual(["127.0.0.1", "http://127.0.0.1:18765", "http://127.0.0.1:18765/"]);
    expect(local.endpoints_total).toBe(3);
    expect(local.last_seen).toBe("2026-11-03T00:00:00Z");
  });
  it("tronca gli endpoint ma li conta tutti", () => {
    const g = groupByHost(Array.from({ length: 25 }, (_, i) => f(`http://h:${8000 + i}/`, "info")), 20);
    expect(g[0].endpoints).toHaveLength(20);
    expect(g[0].endpoints_total).toBe(25);
  });
  it("i dati demo hanno l'host coerente con l'asset", () => {
    for (const m of MOCK_FINDINGS) expect(m.host).toBe(hostOf(m.asset));
    const web = groupByHost(MOCK_FINDINGS).find((x) => x.host === "web.esempio.it");
    expect(web?.endpoints_total).toBeGreaterThan(1);
  });
});

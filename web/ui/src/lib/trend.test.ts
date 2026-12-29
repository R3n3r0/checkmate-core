import { describe, expect, it } from "vitest";
import type { FindingTrend } from "@/api/types";
import { buildTrend, clampDays, deltaLabel, shortDate, trendDelta, trendRows } from "./trend";

const trend: FindingTrend = {
  days: 2,
  generated_at: "2026-11-26T09:00:00Z",
  approximation: "x",
  points: [
    { date: "2026-11-24", by_severity: { critical: 1, high: 3 }, total: 4 },
    { date: "2026-11-25", by_severity: { critical: 1, high: 2, low: 1 }, total: 4 },
    { date: "2026-11-26", by_severity: { critical: 2, high: 1, info: 4 }, total: 7 },
  ],
};

describe("righe del grafico", () => {
  it("ha tutte le gravità, anche a zero, e l'etichetta breve", () => {
    const rows = trendRows(trend);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toEqual({ date: "2026-11-24", label: "24/11", total: 4, critical: 1, high: 3, medium: 0, low: 0, info: 0 });
    expect(rows[2].total).toBe(7);
    expect(trendRows(undefined)).toEqual([]);
    expect(shortDate("non-una-data")).toBe("non-una-data");
  });

  it("calcola la variazione sul periodo, totale e per gravità", () => {
    expect(trendDelta(trend)).toEqual({ first: 4, last: 7, delta: 3 });
    expect(trendDelta(trend, "high")).toEqual({ first: 3, last: 1, delta: -2 });
    expect(trendDelta({ ...trend, points: [] })).toBeNull();
    expect([deltaLabel(3), deltaLabel(-2), deltaLabel(0)]).toEqual(["+3", "−2", "invariato"]);
  });

  it("limita i giorni come il server", () => {
    expect([clampDays(0), clampDays(7.9), clampDays(1000), clampDays(Number.NaN)]).toEqual([1, 7, 365, 30]);
  });
});

describe("ricostruzione in demo", () => {
  it("conta gli aperti alla fine di ogni giorno da first_seen e resolved_at", () => {
    const now = new Date("2026-11-26T09:30:00Z");
    const t = buildTrend(
      [
        { severity: "critical", status: "open", first_seen: "2026-11-10T08:00:00Z" },
        // Aperto il 23, risolto il 24 a mezzogiorno: conta solo il 23.
        { severity: "high", status: "resolved", first_seen: "2026-11-23T08:00:00Z", resolved_at: "2026-11-24T12:00:00Z" },
        { severity: "low", status: "open", first_seen: "2026-11-26T09:00:00Z" },
        // Risolto senza data: non si conta.
        { severity: "medium", status: "resolved", first_seen: "2026-11-01T00:00:00Z" },
      ],
      5,
      now,
    );
    expect(t.points.map((p) => p.date)).toEqual(["2026-11-21", "2026-11-22", "2026-11-23", "2026-11-24", "2026-11-25", "2026-11-26"]);
    expect(t.points.map((p) => p.total)).toEqual([1, 1, 2, 1, 1, 2]);
    expect(t.points[2].by_severity.high).toBe(1);
    expect(t.points[5].by_severity.low).toBe(1);
    expect(t.points[5].by_severity.medium).toBe(0);
  });
});

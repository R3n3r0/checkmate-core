import { describe, expect, it } from "vitest";
import type { Finding } from "@/api/types";
import { DEFAULT_SLA, describePolicy, dueAt, dueInfo, formFromPolicy, policyFromForm, samePolicy, slaFormErrors, withSla } from "./sla";

const now = Date.parse("2026-11-26T09:00:00Z");

const base: Finding = {
  id: 1,
  fingerprint: "ab",
  workflow_id: 1,
  asset: "10.0.0.5",
  host: "10.0.0.5",
  kind: "open-port",
  key: "tcp/23",
  severity: "critical",
  title: "Telnet",
  status: "open",
  first_seen: "2026-11-10T09:00:00Z",
  last_seen: "2026-11-26T08:00:00Z",
  resolved_at: null,
  last_run_id: 3,
};

describe("dueAt e withSla", () => {
  it("somma i giorni della gravità a first_seen", () => {
    expect(dueAt(base, DEFAULT_SLA)).toBe("2026-11-17T09:00:00.000Z");
    expect(dueAt({ ...base, severity: "low" }, DEFAULT_SLA)).toBe("2027-05-09T09:00:00.000Z");
  });

  it("info, i ritardi e le date illeggibili non hanno scadenza", () => {
    expect(dueAt({ ...base, severity: "info" }, DEFAULT_SLA)).toBeNull();
    expect(dueAt({ ...base, kind: "sla-breach" }, DEFAULT_SLA)).toBeNull();
    expect(dueAt({ ...base, first_seen: "boh" }, DEFAULT_SLA)).toBeNull();
  });

  it("in ritardo solo se aperto e oltre la scadenza", () => {
    expect(withSla(base, DEFAULT_SLA, now).overdue).toBe(true);
    expect(withSla({ ...base, status: "resolved" }, DEFAULT_SLA, now).overdue).toBe(false);
    expect(withSla({ ...base, severity: "high" }, DEFAULT_SLA, now).overdue).toBe(false);
  });
});

describe("dueInfo", () => {
  it("dice di quanto è in ritardo o quanto manca", () => {
    expect(dueInfo({ status: "open", due_at: "2026-11-17T09:00:00Z", overdue: true }, now)).toEqual({ overdue: true, text: "in ritardo di 9 g", due: "2026-11-17T09:00:00Z" });
    expect(dueInfo({ status: "open", due_at: "2026-12-08T10:00:00Z", overdue: false }, now)?.text).toBe("entro 12 g");
    expect(dueInfo({ status: "open", due_at: "2026-11-26T08:00:00Z", overdue: true }, now)?.text).toBe("scaduto oggi");
  });

  it("si fida di overdue del server e tace senza scadenza o per i risolti", () => {
    expect(dueInfo({ status: "open", due_at: "2026-11-17T09:00:00Z", overdue: false }, now)?.overdue).toBe(false);
    expect(dueInfo({ status: "open", due_at: null }, now)).toBeNull();
    expect(dueInfo({ status: "resolved", due_at: "2026-11-17T09:00:00Z", overdue: false }, now)).toBeNull();
  });
});

describe("form della politica", () => {
  it("accetta solo interi da 0 al massimo", () => {
    const form = formFromPolicy(DEFAULT_SLA);
    expect(slaFormErrors(form)).toEqual({});
    expect(policyFromForm({ ...form, info: " 365 " })).toEqual({ ...DEFAULT_SLA, info: 365 });
    const bad = { ...form, critical: "-1", high: "2.5", medium: "", low: "4000" };
    expect(Object.keys(slaFormErrors(bad)).sort()).toEqual(["critical", "high", "low", "medium"]);
    expect(slaFormErrors(bad).low).toMatch(/3650/);
    expect(policyFromForm(bad)).toBeNull();
  });

  it("confronta e descrive", () => {
    expect(samePolicy(DEFAULT_SLA, { ...DEFAULT_SLA })).toBe(true);
    expect(samePolicy(DEFAULT_SLA, { ...DEFAULT_SLA, info: 1 })).toBe(false);
    expect(describePolicy(DEFAULT_SLA)).toBe("Critica 7 g · Alta 30 g · Media 90 g · Bassa 180 g · Info nessuna");
  });
});

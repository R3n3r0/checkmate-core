import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  applyTriage,
  effectiveTriage,
  endOfDay,
  expiryText,
  matchesTriage,
  maxExpiryDay,
  triageBody,
  triageChips,
  triageFilterFromParam,
  triageFormError,
} from "./triage";
import * as ep from "@/api/endpoints";
import { setMode } from "@/api/mode";
import { normFindingDetail } from "@/api/normalize";
import type { Finding, FindingDetail } from "@/api/types";

const NOW = Date.parse("2026-03-01T12:00:00Z");

const finding = (p: Partial<Finding> = {}): Finding => ({
  id: 1,
  fingerprint: "f",
  workflow_id: 1,
  asset: "10.0.0.1",
  host: "10.0.0.1",
  kind: "open-port",
  key: "tcp/23",
  severity: "high",
  title: "telnet",
  status: "open",
  first_seen: "2026-02-01T00:00:00Z",
  last_seen: "2026-02-28T00:00:00Z",
  resolved_at: null,
  last_run_id: 3,
  triage_state: "none",
  assignee: "",
  ...p,
});

describe("triageFormError", () => {
  it("accetta le modifiche valide", () => {
    expect(triageFormError({ state: "acknowledged" }, NOW)).toBeUndefined();
    expect(triageFormError({ assignee: "bob" }, NOW)).toBeUndefined();
    expect(triageFormError({ state: "false_positive", reason: "honeypot" }, NOW)).toBeUndefined();
    expect(triageFormError({ state: "accepted_risk", reason: "isolata", expires_at: "2026-03-01" }, NOW)).toBeUndefined();
    expect(triageFormError({ state: "accepted_risk", reason: "isolata", expires_at: maxExpiryDay(NOW) }, NOW)).toBeUndefined();
  });
  it("rifiuta quello che rifiuterebbe il server", () => {
    expect(triageFormError({}, NOW)).toMatch(/stato o un assegnatario/);
    expect(triageFormError({ state: "false_positive" }, NOW)).toMatch(/falso positivo/);
    expect(triageFormError({ state: "accepted_risk", reason: " " , expires_at: "2026-06-01" }, NOW)).toMatch(/accettato/);
    expect(triageFormError({ state: "accepted_risk", reason: "x" }, NOW)).toMatch(/fino a quando/);
    expect(triageFormError({ state: "accepted_risk", reason: "x", expires_at: "2026-02-28" }, NOW)).toMatch(/futuro/);
    expect(triageFormError({ state: "accepted_risk", reason: "x", expires_at: "2027-03-02" }, NOW)).toMatch(/un anno/);
    expect(triageFormError({ state: "acknowledged", expires_at: "2026-06-01" }, NOW)).toMatch(/solo per il rischio/);
    expect(triageFormError({ state: "false_positive", reason: "x".repeat(1001) }, NOW)).toMatch(/troppo lungo/);
    expect(triageFormError({ assignee: "a\nb" }, NOW)).toMatch(/una riga/);
  });
  it("triageBody non manda campi vuoti né la scadenza fuori dal rischio accettato", () => {
    expect(triageBody("acknowledged", "  ", "2026-06-01")).toEqual({ state: "acknowledged" });
    expect(triageBody("accepted_risk", " ok ", "2026-06-01")).toEqual({ state: "accepted_risk", reason: "ok", expires_at: "2026-06-01" });
  });
});

describe("stato effettivo e filtri", () => {
  const accepted = finding({ triage_state: "accepted_risk", triage_reason: "x", triage_expires_at: "2026-03-10T23:59:59Z" });
  it("un rischio accettato scaduto vale da valutare", () => {
    expect(effectiveTriage(accepted, NOW)).toBe("accepted_risk");
    expect(effectiveTriage(accepted, Date.parse("2026-03-11T00:00:00Z"))).toBe("none");
    expect(effectiveTriage({}, NOW)).toBe("none");
  });
  it("il filtro dall'URL: assente è «Attivi», all nessun filtro", () => {
    expect(triageFilterFromParam(null)).toBe("active");
    expect(triageFilterFromParam("boh")).toBe("active");
    expect(triageFilterFromParam("all")).toBe("");
    expect(triageFilterFromParam("false_positive")).toBe("false_positive");
    expect(triageFilterFromParam("suppressed")).toBe("suppressed");
  });
  it("matchesTriage come il server", () => {
    const fp = finding({ triage_state: "false_positive", assignee: "bob" });
    expect(matchesTriage(fp, { triage: "active" }, NOW)).toBe(false);
    expect(matchesTriage(fp, { triage: "suppressed" }, NOW)).toBe(true);
    expect(matchesTriage(fp, { triage: "" }, NOW)).toBe(true);
    expect(matchesTriage(fp, { assignee: "bob" }, NOW)).toBe(true);
    expect(matchesTriage(fp, { assignee: "-" }, NOW)).toBe(false);
    expect(matchesTriage(accepted, { expires_within: 30 }, NOW)).toBe(true);
    expect(matchesTriage(accepted, { expires_within: 5 }, NOW)).toBe(false);
    expect(matchesTriage(accepted, { triage: "none" }, Date.parse("2026-04-01T00:00:00Z"))).toBe(true);
  });
  it("le pastiglie dell'host saltano da valutare e gli zeri", () => {
    expect(triageChips({ none: 4, accepted_risk: 2, false_positive: 0, acknowledged: 1 })).toEqual([
      { state: "acknowledged", n: 1 },
      { state: "accepted_risk", n: 2 },
    ]);
    expect(triageChips(undefined)).toEqual([]);
  });
  it("expiryText", () => {
    expect(expiryText("2026-03-10T23:59:59Z", NOW)).toBe("fino al 10/03/26 · tra 10 g");
    expect(expiryText("2026-02-10T23:59:59Z", NOW)).toMatch(/^scaduto il/);
    expect(expiryText(null, NOW)).toBe("");
  });
});

describe("applyTriage (demo)", () => {
  it("applica la modifica e la fa scadere a fine giornata", () => {
    const next = applyTriage(finding(), { state: "accepted_risk", reason: " isolata ", expires_at: "2026-03-10" }, "ada", NOW)!;
    expect(next.triage_state).toBe("accepted_risk");
    expect(next.triage_reason).toBe("isolata");
    expect(Date.parse(next.triage_expires_at!)).toBe(endOfDay("2026-03-10"));
    expect(next.triage_updated_by).toBe("ada");
  });
  it("niente da fare se è già così, e l'assegnatario resta", () => {
    const f = finding({ triage_state: "acknowledged", assignee: "bob" });
    expect(applyTriage(f, { state: "acknowledged" }, "ada", NOW)).toBeNull();
    expect(applyTriage(f, { state: "none" }, "ada", NOW)!.assignee).toBe("bob");
  });
  it("presa in carico e correzione solo sugli aperti", () => {
    const r = finding({ status: "resolved" });
    expect(() => applyTriage(r, { state: "acknowledged" }, "ada", NOW)).toThrow(/risolto/);
    expect(applyTriage(r, { state: "false_positive", reason: "x" }, "ada", NOW)!.triage_state).toBe("false_positive");
  });
});

describe("endpoint del triage in modalità demo", () => {
  beforeAll(() => setMode("demo"));
  afterAll(() => setMode("probing"));

  it("in blocco: aggiorna, segnala i risolti e scrive la storia", async () => {
    const all = await ep.listFindings({ status: "all", triage: "", size: 100 });
    const open = all.items.filter((f) => f.status === "open" && (f.triage_state ?? "none") === "none").slice(0, 2);
    const resolved = all.items.find((f) => f.status === "resolved")!;
    const r = await ep.bulkTriage({ ids: [...open.map((f) => f.id), resolved.id], state: "acknowledged", assignee: "bob" });
    expect(r.updated).toBe(2);
    expect(r.errors.map((e) => e.id)).toEqual([resolved.id]);
    const h = await ep.getTriageHistory(open[0].id);
    expect(h[0]).toMatchObject({ from_state: "none", to_state: "acknowledged", to_assignee: "bob", actor: "demo" });
    const mine = await ep.listFindings({ assignee: "bob", status: "all", triage: "", size: 100 });
    expect(mine.total).toBe(2);
  });

  it("la vista attiva e la dashboard escludono accettati e falsi positivi", async () => {
    const all = await ep.listFindings({ status: "open", triage: "", size: 100 });
    const target = all.items.find((f) => (f.triage_state ?? "none") === "none")!;
    await ep.triageFinding(target.id, { state: "false_positive", reason: "honeypot" });
    const active = await ep.listFindings({ status: "open", triage: "active", size: 100 });
    expect(active.items.some((f) => f.id === target.id)).toBe(false);
    const d = await ep.dashboardSummary();
    expect(d.open_total).toBe(active.total);
    expect(d.false_positive_total).toBeGreaterThanOrEqual(1);
    expect((d.accepted_total ?? 0) + (d.false_positive_total ?? 0) + d.open_total).toBe(all.total);
    await expect(ep.triageFinding(target.id, { state: "accepted_risk", reason: "x" })).rejects.toThrow(/fino a quando/);
  });

  it("commenti nel dettaglio, dal più vecchio", async () => {
    await ep.addFindingComment(1, "primo");
    await ep.addFindingComment(1, "secondo");
    const d = await ep.getFinding(1);
    expect(d.comments.map((c) => c.text).slice(-2)).toEqual(["primo", "secondo"]);
  });
});

describe("normalizzazione e query", () => {
  it("commenti null diventano []", () => {
    expect(normFindingDetail({ ...finding(), events: [], comments: null } as unknown as FindingDetail).comments).toEqual([]);
  });
  it("i filtri del triage arrivano all'export", () => {
    expect(ep.exportPath({ status: "open", triage: "active", assignee: "-", expires_within: 30 }, "csv")).toBe(
      "/api/findings/export.csv?status=open&triage=active&assignee=-&expires_within=30",
    );
    expect(ep.exportPath({ triage: "" }, "pdf")).toBe("/api/reports/findings.pdf");
  });
});

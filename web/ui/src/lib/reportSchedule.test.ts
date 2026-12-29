import { describe, expect, it } from "vitest";
import type { Plugin } from "@/api/types";
import { MOCK_PLUGINS } from "@/api/mock";
import {
  CRON_PRESETS,
  REPORT_NODE_ID,
  buildReportWorkflow,
  cronOf,
  defaultForm,
  findNotify,
  formProblems,
  parseRecipients,
  reportConfigFromFilters,
  type ReportScheduleForm,
} from "./reportSchedule";

const valido = (): ReportScheduleForm => ({
  ...defaultForm(),
  recipients: "security@example.com, soc@example.com\nsecurity@example.com",
  smtpHost: "smtp.example.com",
  from: "scanner@example.com",
  smtpUser: "scanner@example.com",
});

describe("dialog dei report pianificati", () => {
  it("propone giornaliero, settimanale (default) e mensile alle 8", () => {
    expect(CRON_PRESETS.map((p) => p.cron)).toEqual(["0 8 * * *", "0 8 * * 1", "0 8 1 * *"]);
    expect(cronOf(defaultForm())).toBe("0 8 * * 1");
    expect(cronOf({ preset: "custom", cron: " 30 7 * * 1-5 " })).toBe("30 7 * * 1-5");
  });

  it("legge i destinatari senza doppioni e segnala quelli non validi", () => {
    expect(parseRecipients("a@b.it; c@d.it\n\nA@B.it")).toEqual({ ok: ["a@b.it", "c@d.it"], bad: [] });
    expect(parseRecipients("a@b.it, nessuno, x@y").bad).toEqual(["nessuno", "x@y"]);
  });

  it("valida i campi prima di chiamare l'API", () => {
    expect(formProblems(valido())).toEqual({});
    const p = formProblems({ ...defaultForm(), smtpPort: "99999", smtpPasswordEnv: "SMTP PASSWORD", preset: "custom", cron: "*/5 * * * * *" });
    expect(Object.keys(p).sort()).toEqual(["cron", "from", "recipients", "smtpHost", "smtpPasswordEnv", "smtpPort"]);
    expect(formProblems({ ...valido(), recipients: "non-un-indirizzo" }).recipients).toMatch(/non validi/);
  });

  it("riporta i filtri della pagina Finding nella config del nodo", () => {
    const { config, ignored } = reportConfigFromFilters(
      { status: "all", severity: "high", workflow_id: 3, host: "-", kind: "cve", tag: "prod", owner: "team-web", criticality: "high", search: "ssh", asset: "x" },
      7,
    );
    expect(config).toEqual({
      min_severity: "high",
      workflow_ids: [3],
      hosts: ["-"],
      kind: "cve",
      tag: "prod",
      owner: "team-web",
      criticality: "high",
      include_resolved_days: 7,
    });
    expect(ignored).toEqual(["ricerca", "asset"]);
    // "In ritardo" esclude i risolti.
    expect(reportConfigFromFilters({ status: "all", overdue: true }, 7).config).toEqual({ overdue: true });
    expect(reportConfigFromFilters({ status: "open" }, 7)).toEqual({ config: {}, ignored: [] });
    // Il triage della pagina arriva al nodo, che altrimenti terrebbe solo gli attivi.
    expect(reportConfigFromFilters({ status: "open", triage: "active" }, 7).config).toEqual({});
    expect(reportConfigFromFilters({ status: "open", triage: "" }, 7).config).toEqual({ triage: "all" });
    expect(reportConfigFromFilters({ status: "open", triage: "suppressed" }, 7).config).toEqual({ triage: "suppressed" });
    expect(reportConfigFromFilters({ status: "open", triage: "accepted_risk", assignee: "ops", expires_within: 30 }, 7)).toEqual({
      config: { triage: "accepted_risk" },
      ignored: ["assegnatario", "rischi accettati in scadenza"],
    });
    // Un report pianificato non resta legato a un'esecuzione sola.
    expect(reportConfigFromFilters({ status: "open", workflow_id: 3, run_id: 9 }, 7)).toEqual({
      config: { workflow_ids: [3] },
      ignored: ["esecuzione (il report guarda tutti i run del workflow)"],
    });
  });

  it("compone il workflow findings-report → notify(email) con il trigger", () => {
    const { request, cron } = buildReportWorkflow({ severity: "medium" }, { ...valido(), preset: "monthly" }, "notify@subprocess");
    expect(cron).toBe("0 8 1 * *");
    expect(request.enabled).toBe(true);
    expect(request.nodes.map((n) => n.plugin_id)).toEqual([REPORT_NODE_ID, "notify@subprocess"]);
    expect(request.nodes[0].config).toEqual({ min_severity: "medium", compare_days: 30, attachment: "pdf", title: "Report settimanale dei finding" });
    expect(request.nodes[1].config).toEqual({
      channel: "email",
      smtp_host: "smtp.example.com",
      smtp_port: 587,
      from: "scanner@example.com",
      to: ["security@example.com", "soc@example.com"],
      tls: "starttls",
      smtp_user: "scanner@example.com",
      smtp_password_env: "SMTP_PASSWORD",
    });
    expect(request.edges).toEqual([
      { from_key: "report", from_port: "alert", to_key: "email", to_port: "alert" },
      { from_key: "report", from_port: "attachment", to_key: "email", to_port: "attachment" },
    ]);
  });

  it("senza allegato (o con un notify che non lo accetta) collega solo il riepilogo", () => {
    const nessuno = buildReportWorkflow({}, { ...valido(), attachment: "none" }, "notify@subprocess");
    expect(nessuno.request.edges).toHaveLength(1);
    expect(nessuno.request.nodes[0].config?.attachment).toBe("none");
    const vecchio = buildReportWorkflow({}, valido(), "notify@subprocess", false);
    expect(vecchio.request.edges).toHaveLength(1);
    expect(vecchio.request.nodes[0].config?.attachment).toBe("none");
  });

  it("trova il plugin notify che accetta allegati", () => {
    const base = MOCK_PLUGINS.find((p) => p.manifest.name === "notify")!;
    expect(findNotify(MOCK_PLUGINS)?.id).toBe(base.id);
    const vecchio: Plugin = { ...base, id: "notify@so", manifest: { ...base.manifest, inputs: [{ name: "alert", type: "any" }] } };
    expect(findNotify([vecchio, base])?.id).toBe(base.id);
    expect(findNotify([vecchio])?.id).toBe("notify@so");
    expect(findNotify([])).toBeUndefined();
    expect(MOCK_PLUGINS.some((p) => p.id === REPORT_NODE_ID)).toBe(true);
  });
});

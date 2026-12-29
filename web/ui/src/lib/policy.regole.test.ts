import { describe, expect, it } from "vitest";
import {
  EMPTY_RULE_FORM,
  formFromRule,
  requestFromForm,
  ruleChips,
  ruleFormError,
  splitList,
  withEnabled,
  type PolicyRule,
} from "./policy";
import { rule } from "./policy.fixtures";

describe("ruleChips", () => {
  it("elenca le condizioni nell'ordine in cui si leggono", () => {
    expect(ruleChips(rule).map((c) => [c.kind, c.label])).toEqual([
      ["team", "tutti i team"],
      ["except", "eccetto red-team"],
      ["effect", "intrusive"],
      ["origin", "lancio agente"],
      ["secret", "SHODAN_KEY"],
      ["shared", "anche comuni"],
    ]);
  });

  it("un team preciso, senza liste: solo il team", () => {
    const r = { ...rule, team: "web", except_teams: [], secrets: [], effects: [], origins: [], include_shared: false };
    expect(ruleChips(r).map((c) => c.label)).toEqual(["team web"]);
  });

  it("le liste assenti (null dal server) non rompono", () => {
    const r = { ...rule, except_teams: null, effects: null } as unknown as PolicyRule;
    expect(ruleChips(r).map((c) => c.kind)).toEqual(["team", "origin", "secret", "shared"]);
  });
});

describe("form e richiesta", () => {
  it("andata e ritorno dalla regola", () => {
    const req = requestFromForm(formFromRule(rule));
    expect(req).toEqual({
      name: rule.name,
      description: "",
      team: "*",
      except_teams: ["red-team"],
      secrets: ["SHODAN_KEY"],
      effects: ["intrusive"],
      origins: ["agente"],
      windows: [],
      outside_windows: false,
      include_shared: true,
      outcome: "nega",
      enabled: true,
    });
  });

  it("normalizza liste e team, effetti e origini nell'ordine del server", () => {
    const req = requestFromForm({
      ...EMPTY_RULE_FORM,
      name: "  x ",
      team: " Web ",
      exceptTeams: "A, ,b",
      secrets: "K1,, K2 ",
      effects: ["secrets", "net:public"],
      origins: ["agente", "manuale"],
      includeShared: true,
    });
    expect(req.name).toBe("x");
    expect(req.team).toBe("web");
    expect(req.except_teams).toEqual(["a", "b"]);
    expect(req.secrets).toEqual(["K1", "K2"]);
    expect(req.effects).toEqual(["net:public", "secrets"]);
    expect(req.origins).toEqual(["manuale", "agente"]);
    // Con un team preciso «anche comuni» non avrebbe effetto: non si manda.
    expect(req.include_shared).toBe(false);
  });

  it("withEnabled cambia solo l'abilitazione", () => {
    const req = withEnabled(rule, false);
    expect(req.enabled).toBe(false);
    expect({ ...req, enabled: true }).toEqual(requestFromForm(formFromRule(rule)));
  });

  it("splitList", () => {
    expect(splitList("")).toEqual([]);
    expect(splitList(" a ,b,, c")).toEqual(["a", "b", "c"]);
  });
});

describe("ruleFormError", () => {
  const ok = { ...EMPTY_RULE_FORM, name: "r", effects: ["intrusive"] };
  it("un form completo passa", () => {
    expect(ruleFormError(ok)).toBeNull();
  });
  it("chiede nome e almeno una condizione", () => {
    expect(ruleFormError({ ...ok, name: " " })).toMatch(/nome/);
    expect(ruleFormError({ ...ok, effects: [] })).toMatch(/almeno una condizione/);
    expect(ruleFormError({ ...ok, effects: [], secrets: "API_KEY" })).toBeNull();
  });
  it("rifiuta team e segreti malformati", () => {
    expect(ruleFormError({ ...ok, team: "web team" })).toMatch(/Team/);
    expect(ruleFormError({ ...ok, team: "" })).toMatch(/Team/);
    expect(ruleFormError({ ...ok, exceptTeams: "ok, -no" })).toMatch(/-no/);
    expect(ruleFormError({ ...ok, secrets: "1BAD" })).toMatch(/1BAD/);
  });
});

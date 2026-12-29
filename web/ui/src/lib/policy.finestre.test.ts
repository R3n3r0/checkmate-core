import { describe, expect, it } from "vitest";
import {
  approvalText,
  EMPTY_RULE_FORM,
  formFromRule,
  MAX_WINDOWS,
  requestFromForm,
  ruleChips,
  ruleFormError,
  RULE_OUTCOMES,
  splitWindows,
  windowError,
  withEnabled,
  type PolicyRule,
} from "./policy";
import { rule } from "./policy.fixtures";

describe("finestre", () => {
  const ok = { ...EMPTY_RULE_FORM, name: "r", effects: ["intrusive"] };
  it("chip dentro e fuori dalle finestre", () => {
    const r = { ...rule, windows: ["lun-ven 08:00-19:00 Europe/Rome", "sab 10:00-12:00 UTC"] };
    expect(ruleChips(r).filter((c) => c.kind === "window").map((c) => c.label)).toEqual(["lun-ven 08:00-19:00 Europe/Rome", "sab 10:00-12:00 UTC"]);
    const fuori = ruleChips({ ...r, outside_windows: true }).filter((c) => c.kind === "window");
    expect(fuori.map((c) => c.label)).toEqual(["fuori da lun-ven 08:00-19:00 Europe/Rome; sab 10:00-12:00 UTC"]);
  });
  it("andata e ritorno, una per riga", () => {
    const r = { ...rule, windows: ["lun-ven 08:00-19:00 Europe/Rome", "sab,dom 00:00-24:00 UTC"], outside_windows: true };
    const f = formFromRule(r);
    expect(f.windows).toBe("lun-ven 08:00-19:00 Europe/Rome\nsab,dom 00:00-24:00 UTC");
    const req = requestFromForm(f);
    expect(req.windows).toEqual(r.windows);
    expect(req.outside_windows).toBe(true);
    // Senza finestre «fuori» non si manda.
    expect(requestFromForm({ ...f, windows: " \n " }).outside_windows).toBe(false);
    expect(splitWindows("  lun   08:00-09:00  UTC \r\n\n")).toEqual(["lun 08:00-09:00 UTC"]);
  });
  it("controllo leggero della sintassi", () => {
    for (const w of ["lun-ven 08:00-19:00 Europe/Rome", "* 22:00-06:00 UTC", "Mon-Fri 00:00-24:00 America/New_York", "sab,dom 10:00-12:00 Etc/UTC"]) {
      expect(windowError(w), w).toBeNull();
    }
    expect(windowError("lun-ven 08:00-19:00")).toMatch(/giorni> HH:MM/);
    expect(windowError("lunedi 08:00-19:00 UTC")).toMatch(/giorni/);
    expect(windowError("lun 8:00-19:00 UTC")).toMatch(/orario/);
    expect(windowError("lun 24:00-02:00 UTC")).toMatch(/orario/);
    expect(windowError("lun 08:00-08:00 UTC")).toMatch(/coincidono/);
    expect(windowError("lun 08:00-09:00 Local")).toMatch(/fuso/);
    expect(windowError("lun 08:00-09:00 ../etc")).toMatch(/fuso/);
    for (const tz of ["europe/rome", "utc", "Europe//Rome", "./Europe/Rome", "Etc/GMT+1", "CET", "EST", "GMT0"]) {
      expect(windowError(`lun 08:00-09:00 ${tz}`)).toMatch(/fuso/);
    }
    for (const tz of ["UTC", "Etc/UTC", "Europe/Rome", "America/Port-au-Prince"]) {
      expect(windowError(`lun 08:00-09:00 ${tz}`)).toBeNull();
    }
  });
  it("nel form", () => {
    expect(ruleFormError({ ...ok, windows: "lun-ven 08:00-19:00 Europe/Rome" })).toBeNull();
    expect(ruleFormError({ ...ok, windows: "lun-ven 08:00-19:00 Europe/Rome\nboh" })).toMatch(/^Finestra 2:/);
    const molte = Array.from({ length: MAX_WINDOWS + 1 }, (_, i) => `lun ${String(i).padStart(2, "0")}:00-${String(i).padStart(2, "0")}:30 UTC`).join("\n");
    expect(ruleFormError({ ...ok, windows: molte })).toMatch(/Al massimo 20 finestre/);
  });
});

describe("esito approvazione", () => {
  it("il form offre nega e approvazione, con nega come default", () => {
    expect(RULE_OUTCOMES.map((o) => o.value)).toEqual(["nega", "approvazione"]);
    expect(EMPTY_RULE_FORM.outcome).toBe("nega");
  });

  it("andata e ritorno di una regola approvazione, con finestre", () => {
    const r: PolicyRule = { ...rule, outcome: "approvazione", windows: ["lun-ven 08:00-19:00 Europe/Rome"], outside_windows: true };
    const f = formFromRule(r);
    expect(f.outcome).toBe("approvazione");
    const req = requestFromForm(f);
    expect(req.outcome).toBe("approvazione");
    expect(req.windows).toEqual(["lun-ven 08:00-19:00 Europe/Rome"]);
    expect(req.outside_windows).toBe(true);
    expect(withEnabled(r, false).outcome).toBe("approvazione");
    // Un esito sconosciuto dal server torna "nega" nel form, mai "consenti".
    expect(formFromRule({ ...rule, outcome: "forse" }).outcome).toBe("nega");
  });

  it("la chip dell'esito viene prima delle condizioni, solo per approvazione", () => {
    expect(ruleChips({ ...rule, outcome: "approvazione" })[0]).toMatchObject({ kind: "outcome", label: "approvazione" });
    expect(ruleChips(rule).some((c) => c.kind === "outcome")).toBe(false);
  });

  it("le condizioni restano obbligatorie", () => {
    expect(ruleFormError({ ...EMPTY_RULE_FORM, name: "r", outcome: "approvazione" })).toMatch(/almeno una condizione/);
    expect(ruleFormError({ ...EMPTY_RULE_FORM, name: "r", outcome: "approvazione", effects: ["net:private"] })).toBeNull();
  });

  it("approvalText dice lo stato della richiesta", () => {
    expect(approvalText({})).toBeNull();
    expect(approvalText({ approvazione: { id: 12, stato: "pending" } })).toBe("in attesa di approvazione (richiesta #12)");
    expect(approvalText({ approvazione: { id: 12, stato: "approved", decisa_da: "bea@example.com" } })).toBe("approvata da bea@example.com (richiesta #12)");
    expect(approvalText({ approvazione: { id: 3, stato: "rejected", decisa_da: "bea" } })).toBe("rifiutata da bea (richiesta #3)");
    expect(approvalText({ approvazione: { id: 3, stato: "expired", decisa_da: "scadenza" } })).toBe("scaduta senza decisione (richiesta #3)");
  });
});

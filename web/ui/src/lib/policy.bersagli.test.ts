import { describe, expect, it } from "vitest";
import {
  EMPTY_SCOPE_FORM,
  isScope,
  MAX_TARGETS,
  parseTarget,
  parseTargets,
  requestFromScopeForm,
  scopeChips,
  scopeFormError,
  scopeFormFromRule,
  withEnabled,
} from "./policy";
import { rule, scope } from "./policy.fixtures";

describe("parseTarget", () => {
  it("normalizza come Modello.String del server", () => {
    const ok: [string, string][] = [
      [" App.Esempio.IT. ", "app.esempio.it"],
      ["*.Esempio.it", "*.esempio.it"],
      ["*.localhost", "*.localhost"],
      ["10.20.30.40/16", "10.20.0.0/16"],
      ["192.0.2.7", "192.0.2.7"],
      ["[2001:DB8::1]", "2001:db8::1"],
      ["2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"],
      ["2001:db8::ff/112", "2001:db8::/112"],
      ["::ffff:10.0.0.1", "10.0.0.1"],
      ["::1", "::1"],
      ["1::2:3:4:5:6:7", "1:0:2:3:4:5:6:7"],
      ["::ffff:10.0.0.0/120", "::ffff:10.0.0.0/120"],
      ["::/112", "::/112"],
      ["host_interno", "host_interno"],
      // Con zeri iniziali non è un IP: come netip, resta un nome.
      ["010.0.0.1", "010.0.0.1"],
    ];
    for (const [in_, out] of ok) expect(parseTarget(in_), in_).toEqual({ value: out });
  });

  it("rifiuta ciò che rifiuta il server", () => {
    const bad: [string, RegExp][] = [
      ["*", /«\*» non è ammesso/],
      ["10.0.0.0/8", /troppo ampia/],
      ["2001:db8::/64", /troppo ampia/],
      ["10.0.0.0/33", /non è una rete valida/],
      ["10.0.0/16", /non è una rete valida/],
      ["10.0.0.0/016", /non è una rete valida/],
      ["169.254.169.254", /link-local/],
      ["fe80::1", /link-local/],
      ["224.0.0.1", /multicast/],
      ["0.0.0.0", /non specificato/],
      ["::", /non specificato/],
      ["0.0.0.0/16", /contiene indirizzi/],
      ["169.254.0.0/16", /contiene indirizzi/],
      ["*.it", /non è un dominio valido/],
      ["*.*.esempio.it", /non è un dominio valido/],
      ["https://esempio.it", /non è una rete valida/],
      ["a b", /non è un host/],
      ["1:2:3:4:5:6:7:8::", /non è un host/],
      ["x".repeat(254), /non è un host/],
    ];
    for (const [in_, re] of bad) {
      const r = parseTarget(in_);
      expect("error" in r ? r.error : "", in_).toMatch(re);
    }
  });

  it("parseTargets: una voce per riga, senza doppioni, in ordine, con la riga dell'errore", () => {
    expect(parseTargets("b.it\n\n  a.it \r\nB.it\n")).toEqual({ targets: ["a.it", "b.it"], errors: [] });
    expect(parseTargets("a.it\n*\n10.0.0.0/8").errors.map((e) => e.line)).toEqual([2, 3]);
  });
});

describe("ambiti", () => {
  it("isScope separa gli ambiti dalle regole che negano", () => {
    expect([rule, scope].map(isScope)).toEqual([false, true]);
  });

  it("scopeChips: team, i primi bersagli e +N con gli altri nel titolo", () => {
    expect(scopeChips(scope).map((c) => [c.kind, c.label])).toEqual([
      ["team", "team web"],
      ["target", "*.esempio.it"],
      ["target", "10.20.0.0/16"],
      ["target", "app.esempio.it"],
    ]);
    const chips = scopeChips({ team: "*", targets: ["a.it", "b.it", "c.it"] }, 2);
    expect(chips.map((c) => c.label)).toEqual(["tutti i team", "a.it", "b.it", "+1"]);
    expect(chips[3].title).toBe("c.it");
    expect(chips[1].title).toBe("Esattamente a.it");
    expect(scopeChips({ team: "web", targets: ["*.x.it"] })[1].title).toMatch(/non x\.it stesso/);
    expect(scopeChips({ team: "web" }).map((c) => c.kind)).toEqual(["team"]);
  });

  it("andata e ritorno dall'ambito, solo team e bersagli", () => {
    expect(requestFromScopeForm(scopeFormFromRule(scope))).toEqual({
      name: "reti web",
      description: "",
      team: "web",
      except_teams: [],
      secrets: [],
      effects: [],
      origins: [],
      windows: [],
      outside_windows: false,
      include_shared: false,
      outcome: "consenti",
      targets: ["*.esempio.it", "10.20.0.0/16", "app.esempio.it"],
      enabled: true,
    });
  });

  it("withEnabled su un ambito resta un ambito e manda i bersagli salvati", () => {
    const req = withEnabled({ ...scope, targets: ["vecchio valore!"] }, false);
    expect(req.outcome).toBe("consenti");
    expect(req.targets).toEqual(["vecchio valore!"]);
    expect(req.enabled).toBe(false);
  });

  it("scopeFormError", () => {
    const ok = { ...EMPTY_SCOPE_FORM, name: "a", team: "web", targets: "a.it" };
    expect(scopeFormError(ok)).toBeNull();
    expect(scopeFormError({ ...ok, team: "*" })).toBeNull();
    expect(scopeFormError({ ...ok, name: "" })).toMatch(/nome/);
    expect(scopeFormError({ ...ok, team: "" })).toMatch(/Team/);
    expect(scopeFormError({ ...ok, targets: " \n " })).toMatch(/almeno un bersaglio/);
    expect(scopeFormError({ ...ok, targets: "a.it\n10.0.0.0/8" })).toMatch(/^Bersagli, riga 2: .*troppo ampia/);
    const tanti = Array.from({ length: MAX_TARGETS + 1 }, (_, i) => `h${i}.esempio.it`).join("\n");
    expect(scopeFormError({ ...ok, targets: tanti })).toMatch(/Al massimo 256/);
  });
});

import { describe, expect, it } from "vitest";
import { expiresIn, expiresSoon, prettySummary, requesterOf, tokenFromHash, whoDecides } from "./approvals";

const now = Date.parse("2026-11-26T09:00:00Z");

describe("approvals", () => {
  it("dice quanto manca alla scadenza", () => {
    expect(expiresIn("2026-11-26T09:20:00Z", now)).toBe("tra 20 min");
    expect(expiresIn("2026-11-26T14:00:00Z", now)).toBe("tra 5 h");
    expect(expiresIn("2026-11-29T09:00:00Z", now)).toBe("tra 3 g");
    expect(expiresIn("2026-11-26T08:00:00Z", now)).toBe("scaduta");
    expect(expiresIn("non una data", now)).toBe("—");
    expect(expiresSoon("2026-11-26T12:00:00Z", now)).toBe(true);
    expect(expiresSoon("2026-11-27T12:00:00Z", now)).toBe(false);
    expect(expiresSoon("2026-11-26T08:00:00Z", now)).toBe(false);
  });

  it("dice chi decide", () => {
    expect(whoDecides({ approver_role: "operator" })).toBe("un operatore o un amministratore");
    expect(whoDecides({ approver_role: "admin", approvers: ["ciso@example.com"] })).toBe("un amministratore fra ciso@example.com (con SSO)");
  });

  it("indenta il riassunto se è JSON", () => {
    expect(prettySummary('{"a":1}')).toBe('{\n  "a": 1\n}');
    expect(prettySummary('{"a":1…')).toBe('{"a":1…');
    expect(prettySummary(undefined)).toBe("");
  });

  it("legge il token dal frammento", () => {
    const tok = "12.a.1795988715.tyV6fTExOXRYzz9SE2kpvA.LdHn3Ck5ThdDDpK87kevOLP3PFN3IApG7HgdHiL4WFU";
    expect(tokenFromHash(`#t=${tok}`)).toBe(tok);
    expect(tokenFromHash(`t=${tok}`)).toBe(tok);
    expect(tokenFromHash("")).toBe("");
    expect(tokenFromHash("#t=1.a.2")).toBe("");
    expect(tokenFromHash("#t=1.a.2.3.<script>")).toBe("");
    expect(tokenFromHash(`#t=${"a".repeat(300)}`)).toBe("");
  });
});

describe("requesterOf", () => {
  it("legge la forma stabile del server", () => {
    expect(requesterOf(undefined)).toBeNull();
    expect(requesterOf("")).toBeNull();
    expect(requesterOf("persona:sub=s%3B1;email=anna@example.com")).toEqual({ names: ["anna@example.com"], unknown: false });
    expect(requesterOf("persona:sub=s%3B1%2C2")).toEqual({ names: ["subject s;1,2"], unknown: false });
    expect(requesterOf("apikey:id=4;nome=ci%3Dprod,token")).toEqual({
      names: ["token API «ci=prod» (#4)", "un token statico (API_TOKEN o ADMIN_TOKEN)"],
      unknown: false,
    });
    expect(requesterOf("ignoto")).toEqual({ names: [], unknown: true });
    expect(requesterOf("strano")).toEqual({ names: ["strano"], unknown: false });
  });
});

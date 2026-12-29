import { describe, expect, it } from "vitest";
import { denyReason, isRole, permissionsFor } from "./permissions";

describe("permissionsFor", () => {
  it("admin può tutto", () => {
    expect(permissionsFor("admin")).toEqual({ role: "admin", write: true, managePlugins: true, manageSettings: true });
  });

  it("operator scrive ma non gestisce i plugin", () => {
    expect(permissionsFor("operator")).toEqual({ role: "operator", write: true, managePlugins: false, manageSettings: false });
  });

  it("viewer è in sola lettura", () => {
    expect(permissionsFor("viewer")).toEqual({ role: "viewer", write: false, managePlugins: false, manageSettings: false });
  });

  it("un ruolo sconosciuto o mancante non può nulla", () => {
    for (const r of ["anonymous", "", "ADMIN", null, undefined]) {
      expect(permissionsFor(r)).toEqual({ role: null, write: false, managePlugins: false, manageSettings: false });
    }
  });
});

describe("denyReason", () => {
  it("nessun motivo se l'azione è permessa", () => {
    expect(denyReason(permissionsFor("admin"), "managePlugins")).toBeUndefined();
    expect(denyReason(permissionsFor("operator"), "write")).toBeUndefined();
  });

  it("spiega cosa manca", () => {
    expect(denyReason(permissionsFor("operator"), "managePlugins")).toMatch(/admin/);
    expect(denyReason(permissionsFor("viewer"), "write")).toMatch(/sola lettura/);
    expect(denyReason(permissionsFor("viewer"), "managePlugins")).toMatch(/sola lettura/);
    expect(denyReason(permissionsFor("operator"), "manageSettings")).toMatch(/amministratore/);
    expect(denyReason(permissionsFor("admin"), "manageSettings")).toBeUndefined();
  });
});

describe("isRole", () => {
  it("riconosce solo i tre ruoli", () => {
    expect(["admin", "operator", "viewer"].every(isRole)).toBe(true);
    expect(isRole("anonymous")).toBe(false);
    expect(isRole(42)).toBe(false);
  });
});

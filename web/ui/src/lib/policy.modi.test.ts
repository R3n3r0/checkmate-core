import { describe, expect, it } from "vitest";
import { modeRows, newModeTeam, offeredModes } from "./policy";

describe("modalità per team", () => {
  it("la riga * per prima, off se non c'è, poi i team in ordine", () => {
    const rows = modeRows(
      [
        { team: "web", mode: "applica" },
        { team: "api", mode: "registra" },
      ],
      true,
    );
    expect(rows.map((r) => [r.team, r.mode, r.saved])).toEqual([
      ["*", "off", false],
      ["api", "registra", true],
      ["web", "applica", true],
    ]);
    expect(modeRows(null).map((r) => r.team)).toEqual(["*"]);
  });

  it("un valore sconosciuto vale registra, come sul server", () => {
    const [star] = modeRows([{ team: "*", mode: "boh" }], true);
    expect(star).toMatchObject({ team: "*", mode: "registra", saved: true, unknown: "boh" });
  });

  it("senza applica disponibile non si offre, e una riga applica vale registra", () => {
    expect(offeredModes(false).map((m) => m.value)).toEqual(["off", "registra"]);
    expect(offeredModes(true).map((m) => m.value)).toEqual(["off", "registra", "applica"]);
    const [, web] = modeRows([{ team: "web", mode: "applica" }]);
    expect(web).toMatchObject({ team: "web", mode: "registra", saved: true, unknown: "applica" });
  });

  it("newModeTeam normalizza e rifiuta doppioni e nomi malformati", () => {
    const rows = modeRows([{ team: "web", mode: "off" }]);
    expect(newModeTeam(" API ", rows)).toEqual({ team: "api" });
    expect(newModeTeam("web", rows)).toHaveProperty("error");
    expect(newModeTeam("*", rows)).toHaveProperty("error");
    expect(newModeTeam("a b", rows)).toHaveProperty("error");
    expect(newModeTeam("", rows)).toHaveProperty("error");
  });
});

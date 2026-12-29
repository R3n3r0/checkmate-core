import { describe, expect, it } from "vitest";
import { assetsSelectorText, triggerDetail } from "./triggers";

describe("trigger", () => {
  it("descrive il selettore degli asset", () => {
    expect(assetsSelectorText({ param: "host" })).toBe("asset confermati → host");
    expect(assetsSelectorText({ param: "host", tag: "dmz", criticality: "high" })).toBe("asset confermati con tag dmz, criticità ≥ Alta → host");
  });
  it("unisce selettore e valori", () => {
    expect(triggerDetail({})).toBe("");
    expect(triggerDetail({ params: { ports: ["22"] }, assets: { param: "host" } })).toBe("asset confermati → host · ports=22");
  });
});

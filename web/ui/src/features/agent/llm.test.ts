import { describe, expect, it } from "vitest";
import type { LlmSettings } from "@/api/types";
import { agentModelInfo, endpointHost, keyLabel } from "./llm";

const base: LlmSettings = {
  base_url: "https://openrouter.ai/api/v1",
  model: "openai/gpt-4o",
  allow_http: false,
  api_key_set: true,
  api_key_hint: "1234",
  updated_at: null,
  updated_by: "",
  effective: { source: "ui", base_url: "https://openrouter.ai/api/v1", model: "openai/gpt-4o", api_key_set: true },
  default_model: "gpt-4o-mini",
  default_base_url: "https://api.openai.com/v1",
  secret_key_source: "file",
};

describe("agentModelInfo", () => {
  it("senza override usa il modello delle impostazioni", () => {
    expect(agentModelInfo({}, base)).toEqual({ model: "openai/gpt-4o", origin: "impostazioni", endpoint: "https://openrouter.ai", source: "ui" });
  });

  it("il modello del nodo sostituisce quello delle impostazioni, l'endpoint no", () => {
    const i = agentModelInfo({ model: " llama3.1 " }, base);
    expect(i.model).toBe("llama3.1");
    expect(i.origin).toBe("nodo");
    expect(i.endpoint).toBe("https://openrouter.ai");
  });

  it("segnala l'assenza di configurazione e gli errori", () => {
    const none = { ...base, effective: { source: "none" as const, base_url: "", model: "gpt-4o-mini", api_key_set: false } };
    expect(agentModelInfo({}, none).problem).toMatch(/Nessun modello/);
    const err = { ...base, effective: { ...base.effective, error: "chiave non decifrabile" } };
    expect(agentModelInfo({}, err).problem).toBe("chiave non decifrabile");
  });

  it("segnala un provider anthropic rimasto in un workflow salvato", () => {
    expect(agentModelInfo({ provider: "anthropic" }, base).problem).toMatch(/non è più supportato/);
    expect(agentModelInfo({ provider: "openai" }, base).problem).toBeUndefined();
  });
});

describe("keyLabel e endpointHost", () => {
  it("mostra solo le ultime cifre", () => {
    expect(keyLabel({ api_key_set: true, api_key_hint: "1234" })).toBe("impostata ••••1234");
    expect(keyLabel({ api_key_set: true, api_key_hint: "" })).toBe("impostata");
    expect(keyLabel({ api_key_set: false, api_key_hint: "" })).toBe("non impostata");
  });

  it("riduce la URL a schema e host", () => {
    expect(endpointHost("http://127.0.0.1:11434/v1")).toBe("http://127.0.0.1:11434");
    expect(endpointHost("non una url")).toBe("non una url");
  });
});

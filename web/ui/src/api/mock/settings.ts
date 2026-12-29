import type { LlmSettings } from "../types";
import { H, ago } from "./common";

export const MOCK_LLM_SETTINGS: LlmSettings = {
  base_url: "https://api.openai.com/v1",
  model: "gpt-4o-mini",
  allow_http: false,
  api_key_set: true,
  api_key_hint: "1234",
  updated_at: ago(26 * H),
  updated_by: "admin@example.com",
  effective: { source: "ui", base_url: "https://api.openai.com/v1", model: "gpt-4o-mini", api_key_set: true },
  default_model: "gpt-4o-mini",
  default_base_url: "https://api.openai.com/v1",
  secret_key_source: "file",
};

import { describe, expect, it } from "vitest";
import type { ApprovalsNotifyConfig } from "@/api/types";
import { channelFields, DEFAULT_NOTIFY_CONFIG, notifyErrors, notifyValid, parseRecipients, toRequest } from "./approvalsNotify";

const base: ApprovalsNotifyConfig = { ...DEFAULT_NOTIFY_CONFIG };

describe("channelFields", () => {
  it("mostra la URL per webhook, slack e teams", () => {
    expect(channelFields("webhook").url).toBe(true);
    expect(channelFields("slack").url).toBe(true);
    expect(channelFields("teams").url).toBe(true);
    expect(channelFields("webhook").urlPlain).toBe(true);
    expect(channelFields("slack").urlPlain).toBe(false);
  });
  it("mostra routing key solo per pagerduty e i campi SMTP solo per email", () => {
    expect(channelFields("pagerduty").routingKey).toBe(true);
    expect(channelFields("webhook").routingKey).toBe(false);
    expect(channelFields("email").email).toBe(true);
    expect(channelFields("slack").email).toBe(false);
  });
});

describe("notifyErrors / notifyValid", () => {
  it("il default (webhook senza destinazione) non è valido", () => {
    expect(notifyErrors(base).url).toBeTruthy();
    expect(notifyValid(base)).toBe(false);
  });
  it("webhook con url_env è valido", () => {
    expect(notifyValid({ ...base, url_env: "W_URL" })).toBe(true);
  });
  it("slack rifiuta la URL in chiaro, accetta url_env", () => {
    expect(notifyValid({ ...base, channel: "slack", url: "https://hooks.slack.com/x" })).toBe(false);
    expect(notifyValid({ ...base, channel: "slack", url_env: "SLACK_URL" })).toBe(true);
  });
  it("pagerduty richiede routing_key_env", () => {
    expect(notifyValid({ ...base, channel: "pagerduty" })).toBe(false);
    expect(notifyValid({ ...base, channel: "pagerduty", routing_key_env: "PD" })).toBe(true);
  });
  it("email richiede host, mittente e destinatari", () => {
    expect(notifyValid({ ...base, channel: "email" })).toBe(false);
    expect(notifyValid({ ...base, channel: "email", smtp_host: "s", from: "a@e", to: ["b@e"] })).toBe(true);
  });
  it("email tls none richiede il consenso all'invio in chiaro", () => {
    const c: ApprovalsNotifyConfig = { ...base, channel: "email", smtp_host: "s", from: "a@e", to: ["b@e"], tls: "none" };
    expect(notifyValid(c)).toBe(false);
    expect(notifyValid({ ...c, allow_insecure: true })).toBe(true);
  });
  it("il promemoria richiede minuti validi", () => {
    expect(notifyValid({ ...base, url_env: "W", reminder: true, reminder_before_minutes: 0 })).toBe(false);
    expect(notifyValid({ ...base, url_env: "W", reminder: true, reminder_before_minutes: 60 })).toBe(true);
  });
});

describe("toRequest", () => {
  it("toglie i campi non pertinenti al canale", () => {
    const req = toRequest({ ...base, channel: "webhook", url_env: "W", routing_key_env: "PD", smtp_host: "s" });
    expect(req.url_env).toBe("W");
    expect(req.routing_key_env).toBeUndefined();
    expect(req.smtp_host).toBeUndefined();
  });
  it("per slack non manda la URL in chiaro", () => {
    const req = toRequest({ ...base, channel: "slack", url: "https://hooks.slack.com/x", url_env: "" });
    expect(req.url).toBeUndefined();
    expect(req.url_env).toBeUndefined();
  });
  it("email include host, mittente, destinatari e tls", () => {
    const req = toRequest({ ...base, channel: "email", smtp_host: "s", from: "a@e", to: ["b@e", "c@e"], tls: "starttls" });
    expect(req.smtp_host).toBe("s");
    expect(req.to).toEqual(["b@e", "c@e"]);
    expect(req.tls).toBe("starttls");
  });
});

describe("parseRecipients", () => {
  it("separa per riga, virgola e punto e virgola, togliendo i vuoti", () => {
    expect(parseRecipients("a@e\nb@e, c@e;\n\n d@e ")).toEqual(["a@e", "b@e", "c@e", "d@e"]);
  });
});

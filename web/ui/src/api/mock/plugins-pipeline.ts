import type { Plugin } from "../types";

// Plugin di diff, allarme, notifica, report e routing LLM della pipeline.
export const PLUGINS_PIPELINE: Plugin[] = [
  {
    id: "baseline-diff@subprocess",
    name: "baseline-diff",
    runtime: "subprocess",
    trust: "trusted",
    signed: true,
    manifest: {
      name: "baseline-diff",
      version: "0.1.0",
      category: "diff",
      description: "Confronta le porte aperte col baseline ed emette 'drift' solo su differenze.",
      config_schema: { type: "object", properties: {} },
      inputs: [
        { name: "baseline", type: "inventory", required: true },
        { name: "open_ports", type: "scanresult", required: true },
      ],
      outputs: [
        { name: "drift", type: "alert" },
        { name: "ok", type: "status" },
      ],
      ui: { type: "json" },
    },
  },
  {
    id: "alert@subprocess",
    name: "alert",
    runtime: "subprocess",
    trust: "trusted",
    signed: true,
    manifest: {
      name: "alert",
      version: "0.1.0",
      category: "alert",
      description: "Genera un allarme con severità a partire da un drift rilevato.",
      config_schema: {
        type: "object",
        properties: {
          severity: { type: "string", title: "Severità", enum: ["info", "low", "medium", "high", "critical"], default: "high" },
          title: { type: "string", title: "Titolo" },
        },
      },
      inputs: [{ name: "drift", type: "alert", required: true }],
      outputs: [{ name: "alert", type: "alert" }],
      ui: { type: "severity" },
    },
  },
  {
    id: "notify@subprocess",
    name: "notify",
    runtime: "subprocess",
    trust: "trusted",
    signed: true,
    manifest: {
      name: "notify",
      version: "0.1.0",
      category: "alert",
      description: "Consegna un allarme via email, webhook o Slack.",
      config_schema: {
        type: "object",
        properties: {
          channel: { type: "string", title: "Canale", enum: ["email", "webhook", "slack"], default: "email" },
          to: { type: "array", title: "Destinatari", items: { type: "string" } },
          dry_run: { type: "boolean", title: "Solo prova", default: true, description: "Non invia nulla, mostra il messaggio" },
        },
        required: ["channel"],
      },
      inputs: [
        { name: "alert", type: "any" },
        { name: "attachment", type: "attachment", description: "File da allegare all'email: PDF, HTML o CSV fino a 10 MiB" },
      ],
      outputs: [{ name: "sent", type: "status" }],
      ui: { type: "text" },
    },
  },
  {
    id: "port-report@so",
    name: "port-report",
    runtime: "so",
    trust: "trusted",
    signed: true,
    manifest: {
      name: "port-report",
      version: "0.1.0",
      category: "healthcheck",
      description: "Riepiloga una lista di porte aperte ricevuta da un nodo a monte.",
      config_schema: { type: "object", properties: {} },
      inputs: [{ name: "open_ports", type: "scanresult" }],
      outputs: [
        { name: "summary", type: "report" },
        { name: "count", type: "number" },
      ],
      ui: { type: "text" },
    },
  },
  {
    id: "llm-router@subprocess",
    name: "llm-router",
    runtime: "subprocess",
    trust: "untrusted",
    signed: false,
    manifest: {
      name: "llm-router",
      version: "0.1.0",
      category: "llm",
      description: "Nodo LLM (multi-provider): decide dinamicamente quali plugin a valle attivare in base al contesto.",
      config_schema: {
        type: "object",
        properties: {
          provider: { type: "string", title: "Provider", enum: ["anthropic", "openai", "heuristic"] },
          model: { type: "string", title: "Modello" },
          system: { type: "string", title: "Istruzione di sistema", format: "textarea" },
        },
      },
      inputs: [{ name: "context", type: "any" }],
      outputs: [
        { name: "alert", type: "any" },
        { name: "report", type: "any" },
        { name: "ignore", type: "any" },
      ],
      ui: { type: "text" },
    },
  },
];

import type { Plugin } from "../types";

// Plugin integrati nell'host: agente/planner LLM e nodi sui finding.
export const PLUGINS_BUILTIN: Plugin[] = [
  {
    id: "agent@builtin",
    name: "agent",
    runtime: "builtin",
    manifest: {
      name: "agent",
      version: "0.1.0",
      category: "llm",
      description: "Agente LLM (Eino): dato un obiettivo, sceglie a runtime quali plugin installati chiamare fra quelli ammessi, solo verso le destinazioni autorizzate.",
      config_schema: {
        type: "object",
        required: ["objective", "allowed_tools", "targets"],
        properties: {
          objective: { type: "string", format: "textarea", title: "Obiettivo" },
          allowed_tools: {
            type: "array",
            items: { type: "string" },
            title: "Strumenti ammessi",
            "x-ui": "plugin-multiselect",
            "x-ui-categories": ["scan", "webappscan", "healthcheck"],
          },
          targets: { type: "string", format: "textarea", title: "Destinazioni autorizzate", placeholder: "example.com" },
          max_steps: { type: "integer", title: "Passi massimi del modello", default: 8, minimum: 1, maximum: 25 },
          max_tool_calls: { type: "integer", title: "Chiamate massime agli strumenti", default: 10, minimum: 1, maximum: 30 },
          timeout_s: { type: "integer", title: "Timeout complessivo (s)", default: 300, minimum: 1, maximum: 600 },
          model: { type: "string", title: "Modello", description: "Facoltativo: sostituisce per questo nodo il modello di Impostazioni → Modello LLM (agente)" },
        },
      },
      inputs: [{ name: "data", type: "any" }],
      outputs: [
        { name: "report", type: "text" },
        { name: "result", type: "agenttrace" },
        { name: "findings", type: "findings" },
        { name: "agent_findings", type: "findings" },
      ],
      ui: { type: "agent" },
    },
  },
  {
    id: "planner@builtin",
    name: "planner",
    runtime: "builtin",
    manifest: {
      name: "planner",
      version: "0.1.0",
      category: "llm",
      description:
        "Planner ReWOO: dato l'ingaggio approvato del run, lo decompone UNA VOLTA in un piano di task. La ricognizione non distruttiva diventa worker ReAct (agent@builtin); le azioni offensive diventano nodi del flow da approvare, mai tool-call. Il piano è dati: l'esecuzione la fa l'engine, ri-validando perimetro e policy al lancio.",
      config_schema: {
        type: "object",
        required: ["objective"],
        properties: {
          objective: { type: "string", format: "textarea", title: "Obiettivo" },
          recon_tools: {
            type: "array",
            items: { type: "string" },
            title: "Strumenti di ricognizione",
            "x-ui": "plugin-multiselect",
            "x-ui-categories": ["scan", "webappscan", "healthcheck"],
          },
          offensive_tools: { type: "array", items: { type: "string" }, title: "Azioni offensive", "x-ui": "plugin-multiselect" },
          max_task: { type: "integer", title: "Task massimi del piano", default: 12, minimum: 1, maximum: 40 },
          model: { type: "string", title: "Modello" },
        },
      },
      inputs: [{ name: "data", type: "any" }],
      outputs: [
        { name: "plan", type: "any" },
        { name: "report", type: "text" },
        { name: "task", type: "any" },
        { name: "task_offensivo", type: "any" },
      ],
      ui: { type: "rewoo" },
    },
  },
  {
    id: "sla-breaches@builtin",
    name: "sla-breaches",
    runtime: "builtin",
    manifest: {
      name: "sla-breaches",
      version: "0.1.0",
      category: "diff",
      description: "Nodo integrato nell'host: emette come finding sla-breach i finding aperti oltre la scadenza della politica SLA (Impostazioni → Scadenze SLA).",
      config_schema: {
        type: "object",
        properties: {
          min_severity: { type: "string", enum: ["info", "low", "medium", "high", "critical"], title: "Gravità minima" },
          workflow_id: { type: "integer", title: "Solo il workflow", minimum: 0 },
          kind: { type: "string", title: "Solo il kind" },
          host: { type: "string", title: "Solo l'host" },
          max_findings: { type: "integer", title: "Massimo finding", default: 500, minimum: 1, maximum: 5000 },
        },
      },
      inputs: [],
      outputs: [
        { name: "findings", type: "findings" },
        { name: "result", type: "slasummary" },
      ],
      ui: { type: "table", columns: ["asset", "severity", "title", "owner", "first_seen", "due_at", "days_overdue"] },
    },
  },
  {
    id: "finding-events@builtin",
    name: "finding-events",
    runtime: "builtin",
    manifest: {
      name: "finding-events",
      version: "0.1.0",
      category: "diff",
      description: "Nodo integrato nell'host: gira per ultimo, con i finding del run già registrati, ed emette quelli nuovi, risolti, riaperti e cambiati, con owner, tags e criticality dell'host.",
      config_schema: {
        type: "object",
        properties: {
          min_severity: { type: "string", enum: ["info", "low", "medium", "high", "critical"], title: "Gravità minima" },
          kind: { type: "string", title: "Solo il kind" },
          host: { type: "string", title: "Solo l'host" },
          ignore_evidence: { type: "boolean", title: "Ignora i cambi delle sole evidenze", default: false },
          max_findings: { type: "integer", title: "Massimo eventi", default: 500, minimum: 1, maximum: 5000 },
        },
      },
      inputs: [{ name: "findings", type: "findings" }],
      outputs: [
        { name: "new", type: "findings" },
        { name: "resolved", type: "findings" },
        { name: "reopened", type: "findings" },
        { name: "changed", type: "findings" },
        { name: "events", type: "findings" },
        { name: "result", type: "findingevents" },
      ],
      ui: { type: "table", columns: ["event", "asset", "severity", "title", "owner"] },
    },
  },
  {
    id: "findings-report@builtin",
    name: "findings-report",
    runtime: "builtin",
    manifest: {
      name: "findings-report",
      version: "0.1.0",
      category: "transform",
      description:
        "Nodo integrato nell'host: compone dallo stato attuale dei finding il report (filtri per workflow, host, gravità, tag, proprietario e criticità) con riepilogo Markdown, HTML e allegato PDF. Con un trigger cron e notify(email) manda il report settimanale.",
      config_schema: {
        type: "object",
        properties: {
          title: { type: "string", title: "Titolo" },
          workflow_ids: { type: "array", title: "Solo i workflow", items: { type: "integer" } },
          hosts: { type: "array", title: "Solo gli host", items: { type: "string" } },
          kind: { type: "string", title: "Solo il kind" },
          min_severity: { type: "string", enum: ["info", "low", "medium", "high", "critical"], title: "Gravità minima" },
          tag: { type: "string", title: "Tag dell'host" },
          owner: { type: "string", title: "Proprietario dell'host" },
          criticality: { type: "string", enum: ["low", "medium", "high", "critical", "-"], title: "Criticità minima dell'host" },
          overdue: { type: "boolean", title: "Solo in ritardo sullo SLA", default: false },
          include_resolved_days: { type: "integer", title: "Risolti degli ultimi giorni", default: 0, minimum: 0, maximum: 365 },
          compare_days: { type: "integer", title: "Periodo del confronto (giorni)", default: 7, minimum: 1, maximum: 365 },
          max_findings: { type: "integer", title: "Finding nel report", default: 500, minimum: 1, maximum: 5000 },
          attachment: { type: "string", enum: ["pdf", "html", "csv", "none"], title: "Allegato", default: "pdf" },
          max_attachment_bytes: { type: "integer", title: "Dimensione massima (byte)", default: 5242880, minimum: 1024, maximum: 10485760 },
        },
      },
      inputs: [],
      outputs: [
        { name: "report", type: "report" },
        { name: "alert", type: "alert" },
        { name: "html", type: "html" },
        { name: "attachment", type: "attachment" },
        { name: "result", type: "reportsummary" },
      ],
      ui: { type: "text" },
      examples: [
        {
          title: "Report settimanale in PDF per email",
          description:
            "Con un trigger cron il lunedì alle 8 il nodo compone il report dei finding aperti da medium in su; notify(email) lo manda con il riepilogo nel corpo e il PDF in allegato (porta attachment collegata all'ingresso attachment).",
          config: { title: "Report settimanale", min_severity: "medium", compare_days: 7, attachment: "pdf" },
          chain: ["findings-report", "notify"],
        },
        {
          title: "Riepilogo giornaliero su Slack degli host critici",
          description:
            "Ogni mattina il riepilogo Markdown dei finding high e critical sugli host con criticità critical va su Slack con notify, senza allegato: Slack e Teams ricevono solo il testo.",
          config: { min_severity: "high", criticality: "critical", compare_days: 1, attachment: "none" },
          chain: ["findings-report", "notify"],
        },
      ],
    },
  },
];

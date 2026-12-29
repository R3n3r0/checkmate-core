import type { PluginOutput } from "../types";

export const MOCK_EXEC: Record<string, PluginOutput> = {
  "findings-report@builtin": {
    data: {
      report:
        "**Report dei finding**\nGenerato il 2026-11-30 08:00 UTC\n\n**6 finding aperti** (+2 rispetto a 7 giorni fa, quando erano 4)\n- Critica: 1 (7 giorni fa: 1, invariato)\n- Alta: 2 (7 giorni fa: 1, +1)\n\n- Nuovi negli ultimi 7 giorni: 3 (nei 7 giorni prima: 1)\n- In ritardo sullo SLA: 1",
      result: { open: 6, open_delta: 2, compare_days: 7, overdue: 1 },
    },
    render: {
      text: "**Report dei finding**\n\n**6 finding aperti** (+2 rispetto a 7 giorni fa, quando erano 4)\n- Critica: 1\n- Alta: 2\n\n- In ritardo sullo SLA: 1",
    },
  },
  "agent@builtin": {
    data: {
      report: "Verificato example.com con port-scan: 22 e 443 aperte. Nessun altro problema rilevato.",
      result: {
        objective: "valuta l'esposizione di example.com",
        provider: "openai",
        endpoint: "https://api.openai.com",
        model: "gpt-4o-mini",
        targets: ["example.com"],
        tools: ["port-scan@subprocess"],
        steps: [
          { n: 1, tool: "port-scan@subprocess", args: { host: "example.com", ports: "top20" }, duration_ms: 1840, status: "ok", findings: 2, looked: true, targets: ["example.com"], output: '{"findings":[…]}' },
          { n: 2, tool: "port-scan@subprocess", args: { host: "169.254.169.254" }, duration_ms: 0, status: "rifiutato", error: 'destinazione "169.254.169.254" (argomento "host") fuori dal perimetro autorizzato', targets: [] },
        ],
        model_calls: 3,
        tool_calls: 2,
        rejected: 1,
        errors: 0,
        stopped: "completato",
        duration_ms: 9200,
        findings: 2,
        findings_port: "findings",
        coverage: { complete: true },
      },
    },
    render: { text: "Verificato example.com con port-scan: 22 e 443 aperte." },
  },
  "planner@builtin": {
    data: {
      report:
        "Piano ReWOO per l'ingaggio 42 (rev. 3).\nObiettivo: valuta l'esposizione web e gli agenti MCP del perimetro\nPerimetro: example.com, *.example.com, 203.0.113.0/24\n\n3 task: 2 di ricognizione (worker ReAct), 1 offensivi (nodi da approvare).\n- 1. [recon] tls-check@subprocess → example.com\n- 2. [recon] web-screenshot@subprocess → www.example.com\n- 3. [offensivo] mcp-audit@subprocess → www.example.com [da approvare]",
      plan: {
        ingaggio_id: 42,
        ingaggio_versione: 3,
        objective: "valuta l'esposizione web e gli agenti MCP del perimetro",
        perimetro: ["example.com", "*.example.com", "203.0.113.0/24"],
        endpoint: "https://api.openai.com",
        model: "gpt-4o-mini",
        compiti: [
          {
            n: 1,
            tipo: "recon",
            strumento: "tls-check@subprocess",
            nodo: "agent@builtin",
            obiettivo: "Verifica la configurazione TLS di example.com: protocolli, cifrari e scadenza del certificato.",
            bersaglio: "example.com",
            da_gated: false,
            policy: { esito: "consenti", regola: "db:3", motivo: "dentro il perimetro dell'ingaggio" },
          },
          {
            n: 2,
            tipo: "recon",
            strumento: "web-screenshot@subprocess",
            nodo: "agent@builtin",
            obiettivo: "Cattura le pagine pubbliche di www.example.com per inventariare la superficie web.",
            bersaglio: "www.example.com",
            da_gated: false,
            policy: { esito: "consenti", regola: "db:3", motivo: "dentro il perimetro dell'ingaggio" },
          },
          {
            n: 3,
            tipo: "offensivo",
            strumento: "mcp-audit@subprocess",
            nodo: "mcp-audit@subprocess",
            obiettivo: "Audit degli agenti MCP esposti su www.example.com: probe di prompt-injection e confused-deputy non distruttivi.",
            bersaglio: "www.example.com",
            da_gated: true,
            policy: { esito: "approvazione", regola: "db:9", motivo: "azione offensiva: richiede approvazione" },
          },
        ],
        recon: 2,
        offensivi: 1,
        memoria: [
          { id: "f-2201", kind: "finding", punteggio: 0.91 },
          { id: "asset-example-com", kind: "asset", punteggio: 0.77 },
        ],
        generate_calls: 1,
        troncato: false,
        avvisi: [],
      },
    },
    render: {
      text: "Piano ReWOO per l'ingaggio 42: 3 task (2 recon, 1 offensivo da approvare).",
    },
  },
  "port-scan@subprocess": {
    data: { result: { host: "10.0.4.12", open: [22, 443, 8080] } },
    render: {
      rows: [
        { port: 22, open: true },
        { port: 80, open: false },
        { port: 443, open: true },
        { port: 8080, open: true },
      ],
    },
  },
  "nmap-scan@subprocess": {
    data: { services: [{ port: 22, service: "ssh", version: "OpenSSH 8.2p1" }] },
    render: {
      rows: [
        { port: 22, service: "ssh", version: "OpenSSH 8.2p1" },
        { port: 443, service: "https", version: "nginx 1.18.0" },
        { port: 8080, service: "http-proxy", version: "Jetty 9.4.43" },
      ],
    },
  },
  "csv@subprocess": {
    data: { out: { host: "10.0.4.12", owner: "infra" } },
    items: [
      { host: "10.0.4.12", owner: "infra" },
      { host: "10.0.4.13", owner: "infra" },
      { host: "10.0.7.2", owner: "web" },
    ],
    items_port: "out",
    render: { rows: 3 },
  },
  "collect@subprocess": {
    data: { out: [{ host: "10.0.4.12" }, { host: "10.0.4.13" }, { host: "10.0.7.2" }] },
  },
  "import-inventory@subprocess": {
    data: { baseline: { host: "10.0.4.12", expected: [22, 443] } },
    render: { host: "10.0.4.12", expected: [22, 443] },
  },
  "baseline-diff@subprocess": {
    data: { drift: { host: "10.0.4.12", unexpected_open: [8080], missing_open: [] } },
    render: { text: "drift: 8080 aperta ma non prevista dal baseline" },
  },
  "alert@subprocess": {
    data: { alert: { severity: "high", title: "Porta inattesa su 10.0.4.12" } },
    render: { severity: "high", title: "Porta inattesa su 10.0.4.12", text: "8080/tcp aperta, non presente nel baseline" },
  },
  "notify@subprocess": {
    data: { sent: true },
    render: { text: "[dry-run] email a soc@esempio.it: Porta inattesa su 10.0.4.12" },
  },
  "port-report@so": {
    data: { summary: "3 porte aperte: [22 443 8080]", count: 3 },
    render: { text: "3 porte aperte: [22 443 8080]" },
  },
  "llm-router@subprocess": {
    data: { alert: { unexpected_open: [8080] } },
    render: { text: "router → alert (drift rilevato nel contesto)" },
  },
};

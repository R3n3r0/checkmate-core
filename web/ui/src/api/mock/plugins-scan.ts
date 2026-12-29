import type { Plugin } from "../types";

// Plugin di scansione, importazione e trasformazione dei dati nel flow.
export const PLUGINS_SCAN: Plugin[] = [
  {
    id: "port-scan@subprocess",
    name: "port-scan",
    runtime: "subprocess",
    trust: "trusted",
    signed: true,
    manifest: {
      name: "port-scan",
      version: "0.1.0",
      category: "scan",
      description: "Scansione TCP connect: intervalli e insiemi di porte, in parallelo, con timeout e ritentativi.",
      config_schema: {
        type: "object",
        properties: {
          host: { type: "string", title: "Host", description: "IP o hostname. Vuoto = preso dal nodo a monte" },
          ports: { type: "string", title: "Porte", default: "top20", description: "22,80,443 · 8000-8100 · top20 · web · db" },
          concurrency: { type: "integer", title: "Parallelismo", default: 64, maximum: 1024 },
          timeout_ms: { type: "integer", title: "Timeout per porta (ms)", default: 800 },
          retries: { type: "integer", title: "Ritentativi", default: 0, minimum: 0, maximum: 5 },
        },
      },
      inputs: [{ name: "host", type: "any", description: "Host da scansionare" }],
      outputs: [
        { name: "result", type: "scanresult" },
        { name: "findings", type: "findings" },
      ],
      ui: { type: "table", columns: ["port", "open"] },
      examples: [
        {
          title: "Porte web di un host",
          description: "Controllo rapido delle porte HTTP/HTTPS più comuni, con l'esito inviato a notify.",
          config: { host: "10.0.7.2", ports: "web", timeout_ms: 500 },
          chain: ["port-scan", "port-report", "notify"],
        },
      ],
      details:
        "## Uso\n\nScansione **TCP connect**: non servono privilegi. Le porte si indicano come elenco (`22,80,443`), intervallo (`8000-8100`) o insieme (`top20`, `web`, `db`).\n\n| Insieme | Porte |\n|---|---|\n| `web` | 80, 443, 8080, 8443 |\n| `db` | 1433, 3306, 5432, 6379, 27017 |\n\nVedi anche [notify](notify.md) per inviare l'esito.",
    },
  },
  {
    id: "nmap-scan@subprocess",
    name: "nmap-scan",
    runtime: "subprocess",
    trust: "untrusted",
    signed: false,
    rootfs: "nmap-scan",
    manifest: {
      name: "nmap-scan",
      version: "0.2.1",
      category: "scan",
      description: "Rilevamento servizi e versioni con nmap, eseguito nel proprio rootfs isolato.",
      requires: ["nmap"],
      config_schema: {
        type: "object",
        properties: {
          target: { type: "string", title: "Target", description: "Host o CIDR" },
          profile: { type: "string", title: "Profilo", enum: ["quick", "default", "full"], default: "default" },
          scripts: { type: "array", title: "Script NSE", items: { type: "string" } },
        },
        required: ["target"],
      },
      inputs: [{ name: "target", type: "any" }],
      outputs: [
        { name: "services", type: "servicelist" },
        { name: "findings", type: "findings" },
      ],
      ui: { type: "table", columns: ["port", "service", "version"] },
    },
  },
  {
    id: "csv@subprocess",
    name: "csv",
    runtime: "subprocess",
    trust: "trusted",
    signed: true,
    manifest: {
      name: "csv",
      version: "0.1.0",
      category: "transform",
      description: "Legge un CSV e manda le righe nel flow una alla volta: i nodi a valle girano una volta per riga.",
      config_schema: {
        type: "object",
        properties: {
          text: { type: "string", format: "textarea", title: "CSV", description: "Lasciare vuoto se il testo arriva da un nodo a monte" },
          separator: { type: "string", title: "Separatore", default: "," },
          no_header: { type: "boolean", title: "Senza intestazione", default: false },
          mode: { type: "string", title: "Modo", enum: ["iterate", "table"], default: "iterate" },
        },
      },
      inputs: [{ name: "in", type: "any" }],
      outputs: [{ name: "out", type: "any" }],
      ui: { type: "json" },
    },
  },
  {
    id: "collect@subprocess",
    name: "collect",
    runtime: "subprocess",
    trust: "trusted",
    signed: true,
    manifest: {
      name: "collect",
      version: "0.1.0",
      category: "transform",
      description: "Chiude un ciclo: raccoglie i risultati di tutti i giri in una lista sola e prosegue una volta sola.",
      collects: true,
      config_schema: {
        type: "object",
        properties: {
          path: { type: "string", title: "Campo da raccogliere", description: "Vuoto = tiene l'elemento intero" },
          skip_empty: { type: "boolean", title: "Scarta i valori vuoti", default: false },
        },
      },
      inputs: [{ name: "in", type: "any", required: true }],
      outputs: [{ name: "out", type: "any" }],
      ui: { type: "json" },
    },
  },
  {
    id: "import-inventory@subprocess",
    name: "import-inventory",
    runtime: "subprocess",
    trust: "trusted",
    signed: true,
    manifest: {
      name: "import-inventory",
      version: "0.1.0",
      category: "inventory",
      description: "Importa l'inventario di un host: quali porte dovrebbero essere aperte (baseline).",
      config_schema: {
        type: "object",
        properties: {
          host: { type: "string", title: "Host" },
          expected_ports: { type: "array", title: "Porte attese aperte", items: { type: "integer" } },
        },
        required: ["host", "expected_ports"],
      },
      inputs: [],
      outputs: [{ name: "baseline", type: "inventory" }],
      ui: { type: "json" },
    },
  },
];

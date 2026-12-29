import type { RunSummary, Trigger, Workflow } from "../types";
import { H, ago } from "./common";

export const MOCK_WORKFLOWS: Workflow[] = [
  {
    id: 1,
    name: "drift porte perimetro",
    enabled: true,
    params: [
      { name: "host", title: "Host", description: "L'host da controllare", type: "string", required: true, default: "10.0.4.12" },
      { name: "ports", title: "Porte attese", type: "list", default: ["22", "443"] },
    ],
    nodes: [
      { id: 11, name: "import-inventory", plugin_id: "import-inventory@subprocess", config: { host: "{{params.host}}", expected_ports: "{{params.ports}}" }, pos_x: 40, pos_y: 40 },
      { id: 12, name: "port-scan", plugin_id: "port-scan@subprocess", config: { host: "{{params.host}}", ports: "top100" }, pos_x: 40, pos_y: 260 },
      { id: 13, name: "baseline-diff", plugin_id: "baseline-diff@subprocess", config: {}, pos_x: 420, pos_y: 140 },
      { id: 14, name: "alert", plugin_id: "alert@subprocess", config: { severity: "high" }, pos_x: 800, pos_y: 140 },
      { id: 15, name: "notify", plugin_id: "notify@subprocess", config: { channel: "email", to: ["soc@esempio.it"], dry_run: true }, pos_x: 1180, pos_y: 140 },
    ],
    edges: [
      { id: 1, from_node_id: 11, from_port: "baseline", to_node_id: 13, to_port: "baseline" },
      { id: 2, from_node_id: 12, from_port: "result", to_node_id: 13, to_port: "open_ports" },
      { id: 3, from_node_id: 13, from_port: "drift", to_node_id: 14, to_port: "drift" },
      { id: 4, from_node_id: 14, from_port: "alert", to_node_id: 15, to_port: "alert" },
    ],
  },
  {
    id: 2,
    name: "scansione inventario da CSV",
    enabled: true,
    params: [],
    nodes: [
      { id: 21, name: "csv", plugin_id: "csv@subprocess", config: { text: "host,owner\n10.0.4.12,infra\n10.0.4.13,infra\n10.0.7.2,web", mode: "iterate" }, pos_x: 40, pos_y: 120 },
      { id: 22, name: "nmap-scan", plugin_id: "nmap-scan@subprocess", config: { target: "", profile: "quick" }, pos_x: 420, pos_y: 120 },
      { id: 23, name: "collect", plugin_id: "collect@subprocess", config: {}, pos_x: 800, pos_y: 120 },
      { id: 24, name: "notify", plugin_id: "notify@subprocess", config: { channel: "slack", dry_run: true }, pos_x: 1180, pos_y: 120 },
    ],
    edges: [
      { id: 5, from_node_id: 21, from_port: "out", to_node_id: 22, to_port: "target" },
      { id: 6, from_node_id: 22, from_port: "services", to_node_id: 23, to_port: "in" },
      { id: 7, from_node_id: 23, from_port: "out", to_node_id: 24, to_port: "alert" },
    ],
  },
  {
    id: 3,
    name: "report porte settimanale",
    enabled: false,
    params: [],
    nodes: [
      { id: 31, name: "port-scan", plugin_id: "port-scan@subprocess", config: { host: "10.0.7.2", ports: "web" }, pos_x: 40, pos_y: 80 },
      { id: 32, name: "port-report", plugin_id: "port-report@so", config: {}, pos_x: 420, pos_y: 80 },
    ],
    edges: [{ id: 8, from_node_id: 31, from_port: "result", to_node_id: 32, to_port: "open_ports" }],
  },
];

export const MOCK_TRIGGERS: Trigger[] = [
  { id: 1, workflow_id: 1, type: "cron", cron_expr: "*/15 * * * *", enabled: true, created_at: ago(20 * 24 * H) },
  { id: 2, workflow_id: 2, type: "cron", cron_expr: "@every 6h", enabled: true, created_at: ago(10 * 24 * H) },
  { id: 3, workflow_id: 1, type: "cron", cron_expr: "@daily", enabled: true, params: { ports: ["22", "443", "8443"] }, assets: { param: "host", tag: "dmz" }, created_at: ago(5 * 24 * H) },
];

const statuses: RunSummary["status"][] = ["SUCCESS", "SUCCESS", "SUCCESS", "FAILED", "SUCCESS", "SUCCESS"];
export const MOCK_RUNS: RunSummary[] = Array.from({ length: 18 }, (_, i) => {
  const wf = (i % 3) + 1;
  const status = statuses[i % statuses.length];
  return {
    id: 300 - i,
    workflow_id: wf,
    status,
    error: status === "FAILED" ? 'nodo "nmap-scan" (nmap-scan@subprocess): timeout dopo 10m0s' : undefined,
    started_at: ago(i * 47 * 60_000 + 5 * 60_000),
    ...(wf === 1 ? { params: { host: i % 2 ? "web.esempio.it" : "10.0.4.12", ports: ["22", "443"] }, trigger_id: i % 2 ? 3 : 1 } : {}),
  };
});

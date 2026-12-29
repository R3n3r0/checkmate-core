// Simulazione demo dell'esecuzione dei run e dei loro risultati. Interno,
// non ri-esportato dal barrel.

import * as mock from "../mock";
import { demo, nextId, nowIso } from "./state";
import { iterationPlan } from "@/features/flow/graph";
import { digestOf, isConcluded, sortFindings } from "@/lib/runs";
import type { NodeRun, ParamValues, RunFinding, RunResponse, RunSummary, Severity, Workflow } from "../types";

/** Esecuzione simulata: rispetta i giri a valle dei nodi che iterano. */
export function demoRun(wf: Workflow, params?: ParamValues): RunResponse {
  const manifests = new Map(demo.plugins.map((p) => [p.id, p.manifest]));
  const iterating = new Set(
    wf.nodes.filter((n) => (mock.MOCK_EXEC[n.plugin_id]?.items?.length ?? 0) > 0).map((n) => n.id),
  );
  const plan = iterationPlan(
    wf.nodes.map((n) => n.id),
    wf.edges.map((e) => [e.from_node_id, e.to_node_id] as [number, number]),
    iterating,
    (id) => !!manifests.get(wf.nodes.find((n) => n.id === id)?.plugin_id ?? "")?.collects,
  );
  const runs: NodeRun[] = [];
  for (const step of plan) {
    const n = wf.nodes.find((x) => x.id === step.id);
    if (!n) continue;
    const out = mock.MOCK_EXEC[n.plugin_id] ?? { data: {} };
    if (step.loops > 0) {
      for (let g = 1; g <= 3; g++) runs.push({ node_id: n.id, status: "SUCCESS", output: out, iteration: String(g) });
    } else {
      runs.push({ node_id: n.id, status: "SUCCESS", output: out });
    }
  }
  const run: RunResponse = { id: nextId(), workflow_id: wf.id, status: "SUCCESS", started_at: nowIso(), node_runs: runs };
  if (params && Object.keys(params).length) run.params = params;
  run.summary = demoDigest({ id: run.id, workflow_id: wf.id, status: run.status, started_at: run.started_at, params: run.params });
  demo.runs.unshift({ id: run.id, workflow_id: wf.id, status: run.status, started_at: run.started_at, params: run.params, summary: run.summary });
  return run;
}

/* ---------------- risultati dei run (demo) ---------------- */

// Finding simulati di un run: un insieme fisso, di cui ogni run vede una
// parte che dipende dal suo ID, sull'host dei suoi parametri. Così due run
// dello stesso workflow si confrontano con differenze plausibili.
const DEMO_RUN_FINDINGS: { kind: string; key: string; severity: Severity; title: string; path?: string; node: number }[] = [
  { kind: "cve", key: "CVE-2024-6387", severity: "critical", title: "OpenSSH 8.2 vulnerabile a regreSSHion (CVE-2024-6387)", node: 0 },
  { kind: "tls-certificate", key: "expiry", severity: "high", title: "Certificato TLS in scadenza fra 9 giorni", node: 1 },
  { kind: "http-header", key: "strict-transport-security", severity: "medium", title: "Manca Strict-Transport-Security", path: "/", node: 1 },
  { kind: "http-header", key: "content-security-policy", severity: "medium", title: "Manca Content-Security-Policy", path: "/", node: 1 },
  { kind: "http-exposure", key: ".git", severity: "high", title: "Repository .git esposto", path: "/.git/HEAD", node: 2 },
  { kind: "open-port", key: "3306/tcp", severity: "medium", title: "MySQL raggiungibile da Internet (3306/tcp)", node: 0 },
  { kind: "dns-mail", key: "dmarc", severity: "low", title: "DMARC con policy none", node: 2 },
  { kind: "http-header", key: "server", severity: "info", title: "Header Server rivela la versione", path: "/", node: 1 },
  { kind: "tls-protocol", key: "tls1.0", severity: "low", title: "TLS 1.0 ancora accettato", node: 1 },
  { kind: "content-discovery", key: "/backup.zip", severity: "high", title: "File di backup scaricabile", path: "/backup.zip", node: 2 },
];

export function demoRunFindings(r: Pick<RunSummary, "id" | "workflow_id" | "params" | "status">): RunFinding[] {
  const wf = demo.workflows.find((w) => w.id === r.workflow_id);
  const nodi = wf?.nodes ?? [];
  const p = r.params ?? {};
  const host = typeof p.host === "string" ? p.host : typeof p.domain === "string" ? p.domain : `wf${r.workflow_id}.esempio.it`;
  const out: RunFinding[] = [];
  DEMO_RUN_FINDINGS.forEach((t, i) => {
    if ((r.id + i) % 4 === 0) return; // non visto in questo run
    const severity: Severity = t.kind === "tls-certificate" && r.id % 2 === 0 ? "critical" : t.severity;
    const asset = t.path ? `https://${host}${t.path}` : host;
    out.push({
      fingerprint: `${t.kind}|${t.key}|${asset}`,
      severity,
      title: severity === t.severity ? t.title : "Certificato TLS in scadenza fra 2 giorni",
      asset,
      kind: t.kind,
      node_id: nodi.length ? nodi[t.node % nodi.length].id : undefined,
    });
  });
  return r.status === "FAILED" ? sortFindings(out.slice(0, 3)) : sortFindings(out);
}

function demoDigest(r: Pick<RunSummary, "id" | "workflow_id" | "params" | "status" | "started_at">) {
  const fs = demoRunFindings(r);
  const wf = demo.workflows.find((w) => w.id === r.workflow_id);
  const n = wf?.nodes.length ?? 1;
  return digestOf(fs, {
    events: { new: r.id % 3, resolved: (r.id + 1) % 3, changed: r.id % 2, reopened: r.id % 5 === 0 ? 1 : 0 },
    nodes: r.status === "FAILED" ? { SUCCESS: Math.max(n - 2, 0), FAILED: 1, SKIPPED: n > 1 ? 1 : 0 } : { SUCCESS: n },
    assets_discovered: r.id % 3 === 0 ? 2 : 0,
    duration_ms: 40_000 + (r.id % 7) * 9_000,
  });
}

// I run demo più vecchi di questi hanno l'output potato, come dopo la
// pulizia del server.
const DEMO_PRUNED_BELOW = 286;

export function demoRunSummary(r: RunSummary): RunSummary {
  if (!isConcluded(r.status)) return r;
  return { ...r, summary: r.summary ?? demoDigest(r), output_pruned: r.id < DEMO_PRUNED_BELOW || undefined };
}

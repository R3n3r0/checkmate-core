// La traccia del nodo agente (agent@builtin), come arriva sull'uscita
// "result": la si legge con prudenza, perché un NodeRun vecchio o troncato
// può non averla per intero.

import type { PolicyDecision } from "@/api/types";
import { tr } from "@/lib/i18n";

export interface AgentStep {
  n: number;
  tool: string;
  tool_name?: string;
  args?: Record<string, unknown>;
  duration_ms: number;
  status: "ok" | "errore" | "rifiutato" | "limite" | string;
  error?: string;
  output?: string;
  findings?: number;
  looked?: boolean;
  targets?: string[];
  /** Decisione della policy sulla chiamata, anche quando consente; assente se la chiamata è stata rifiutata prima (perimetro, limite) o in tracce vecchie. */
  policy?: PolicyDecision;
}

export interface AgentTrace {
  objective: string;
  provider: string;
  /** Schema e host dell'endpoint LLM (tracce recenti). */
  endpoint?: string;
  model: string;
  targets: string[];
  tools: string[];
  steps: AgentStep[];
  model_calls: number;
  tool_calls: number;
  rejected: number;
  errors: number;
  stopped: string;
  duration_ms: number;
  findings: number;
  findings_port: string;
  coverage: { complete: boolean; missing?: string[] };
  warnings?: string[];
}

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const str = (v: unknown) => (typeof v === "string" ? v : "");
const ESITI: readonly string[] = ["consenti", "nega", "approvazione"];
const decisione = (v: unknown): PolicyDecision | undefined =>
  isObj(v) && ESITI.includes(str(v.esito)) ? { esito: str(v.esito) as PolicyDecision["esito"], regola: str(v.regola), motivo: str(v.motivo), ...(v.solo_registra === true && { solo_registra: true }) } : undefined;
const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** Legge la traccia da data.result; null se non ha la forma attesa. */
export function asAgentTrace(v: unknown): AgentTrace | null {
  if (!isObj(v) || !Array.isArray(v.steps)) return null;
  const cov = isObj(v.coverage) ? v.coverage : {};
  return {
    objective: str(v.objective),
    provider: str(v.provider),
    endpoint: str(v.endpoint) || undefined,
    model: str(v.model),
    targets: strs(v.targets),
    tools: strs(v.tools),
    steps: v.steps.filter(isObj).map((s, i) => ({
      n: num(s.n) || i + 1,
      tool: str(s.tool),
      tool_name: str(s.tool_name) || undefined,
      args: isObj(s.args) ? s.args : undefined,
      duration_ms: num(s.duration_ms),
      status: str(s.status) || "ok",
      error: str(s.error) || undefined,
      output: str(s.output) || undefined,
      findings: num(s.findings),
      looked: s.looked === true,
      targets: strs(s.targets),
      policy: decisione(s.policy),
    })),
    model_calls: num(v.model_calls),
    tool_calls: num(v.tool_calls),
    rejected: num(v.rejected),
    errors: num(v.errors),
    stopped: str(v.stopped),
    duration_ms: num(v.duration_ms),
    findings: num(v.findings),
    findings_port: str(v.findings_port),
    coverage: { complete: cov.complete === true, missing: strs(cov.missing) },
    warnings: strs(v.warnings),
  };
}

/** Dice se la chiamata è stata fermata dalla policy (negata, o con un esito che l'agente non gestisce). */
export function stepDeniedByPolicy(s: AgentStep): boolean {
  return s.status === "rifiutato" && !!s.policy && s.policy.esito !== "consenti";
}

/** Etichetta leggibile del motivo di arresto. */
export function stoppedLabel(s: string): string {
  switch (s) {
    case "completato":
      return tr("rv.stop.done");
    case "max_steps":
      return tr("rv.stop.maxSteps");
    case "timeout":
      return tr("rv.stop.timeout");
    case "errore_modello":
      return tr("rv.stop.modelError");
    default:
      return s || "—";
  }
}

/** Durata in forma breve: 850 ms, 12.3 s, 2 min 5 s. */
export function shortDuration(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const m = Math.floor(ms / 60_000);
  return `${m} min ${Math.round((ms % 60_000) / 1000)} s`;
}

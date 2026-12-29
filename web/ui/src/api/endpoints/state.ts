// Stato condiviso della modalità demo e piccoli helper usati da tutti i
// moduli di endpoints. Non fa parte dell'API pubblica: il barrel non lo
// ri-esporta. In demo ogni funzione risponde con i dati di mock.ts (copie
// mutabili in memoria, così creare un host o salvare un flow ha un effetto
// visibile finché la pagina resta aperta).

import { ApiError } from "../client";
import * as mock from "../mock";
import { DEFAULT_SLA, MAX_SLA_DAYS } from "@/lib/sla";
import { DEFAULT_NOTIFY_CONFIG } from "@/lib/approvalsNotify";
import type {
  ApprovalsNotifySettings,
  Finding,
  FindingComment,
  SlaSettings,
  TriageEvent,
  WorkflowRevisionDetail,
} from "../types";

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

// Stato demo: copie dei mock, modificabili.
export const demo = {
  plugins: clone(mock.MOCK_PLUGINS),
  hosts: clone(mock.MOCK_HOSTS),
  services: clone(mock.MOCK_SERVICES),
  ports: clone(mock.MOCK_PORTS),
  workflows: clone(mock.MOCK_WORKFLOWS),
  triggers: clone(mock.MOCK_TRIGGERS),
  runs: clone(mock.MOCK_RUNS),
  llm: clone(mock.MOCK_LLM_SETTINGS),
  sla: { policy: { ...DEFAULT_SLA }, default: { ...DEFAULT_SLA }, custom: false, max_days: MAX_SLA_DAYS, updated_at: null, updated_by: "" } as SlaSettings,
  approvalsNotify: {
    config: { ...DEFAULT_NOTIFY_CONFIG },
    default: { ...DEFAULT_NOTIFY_CONFIG },
    custom: false,
    updated_at: null,
    updated_by: "",
  } as ApprovalsNotifySettings,
  assets: clone(mock.MOCK_ASSETS),
  // Triage per ID del finding, con qualche decisione già presa perché la
  // demo mostri badge e contatori.
  triage: clone(mock.MOCK_TRIAGE) as Record<number, Partial<Finding>>,
  comments: {} as Record<number, FindingComment[]>,
  history: {} as Record<number, TriageEvent[]>,
  // Versioni dei workflow, per ID: la più recente in fondo.
  revisions: {} as Record<number, WorkflowRevisionDetail[]>,
  seq: 1000,
};
export const nextId = () => ++demo.seq;
export const nowIso = () => new Date().toISOString();
export const demoOnly = () => {
  throw new ApiError(400, "Non disponibile in modalità demo: avvia il server per usare questa funzione.");
};

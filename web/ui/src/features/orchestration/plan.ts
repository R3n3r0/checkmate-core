// Il piano ReWOO del nodo planner (planner@builtin), come arriva sull'uscita
// "plan": la decomposizione dell'ingaggio in task. È DATI, non azioni — il
// planner non esegue nulla. Lo si legge con prudenza, perché un NodeRun vecchio
// o troncato può non avere il piano per intero, e perché l'obiettivo di ogni
// task è testo scritto dal modello (dato non fidato).

import type { PolicyDecision } from "@/api/types";

/** Un task del piano: recon (worker ReAct agent@builtin) o offensivo (nodo da approvare). */
export interface PlanTask {
  n: number;
  /** "recon" o "offensivo": lo decide il catalogo dei plugin, non il modello. */
  tipo: "recon" | "offensivo" | string;
  /** Il plugin del task. */
  strumento: string;
  /** Il nodo del flow che lo esegue: agent@builtin per la ricognizione, lo stesso plugin per un'azione offensiva. */
  nodo: string;
  /** Cosa il task deve fare, come l'ha scritto il modello: dato non fidato. */
  obiettivo: string;
  /** Host/IP/rete del task, già validato contro il perimetro dell'ingaggio; vuoto se nessuno ammesso. */
  bersaglio?: string;
  /** Vero per ogni azione offensiva: diventa un nodo gated da approvazione, mai una tool-call. */
  da_gated: boolean;
  /** Anteprima di cosa deciderebbe la policy sul task (origine planner), non la decisione al lancio. */
  policy?: PolicyDecision;
}

/** Un ricordo della conoscenza entrato nel piano: identità e punteggio, non il testo grezzo. */
export interface PlanMemory {
  id: string;
  kind: string;
  punteggio: number;
}

/** Il piano decomposto dal planner. */
export interface Plan {
  ingaggio_id: number;
  ingaggio_versione: number;
  objective: string;
  perimetro: string[];
  endpoint?: string;
  model: string;
  compiti: PlanTask[];
  recon: number;
  offensivi: number;
  memoria: PlanMemory[];
  /** Quante chiamate al modello: il planner ne fa una sola (ReWOO). */
  generate_calls: number;
  troncato: boolean;
  avvisi: string[];
}

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const str = (v: unknown) => (typeof v === "string" ? v : "");
const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const ESITI: readonly string[] = ["consenti", "nega", "approvazione"];
const decisione = (v: unknown): PolicyDecision | undefined =>
  isObj(v) && ESITI.includes(str(v.esito))
    ? {
        esito: str(v.esito) as PolicyDecision["esito"],
        regola: str(v.regola),
        motivo: str(v.motivo),
        ...(v.solo_registra === true && { solo_registra: true }),
        ...((v.netguard === "applica" || v.netguard === "registra") && { netguard: v.netguard as "applica" | "registra" }),
      }
    : undefined;

/** Legge il piano da data.plan; null se non ha la forma attesa. */
export function asPlan(v: unknown): Plan | null {
  if (!isObj(v) || !Array.isArray(v.compiti)) return null;
  return {
    ingaggio_id: num(v.ingaggio_id),
    ingaggio_versione: num(v.ingaggio_versione),
    objective: str(v.objective),
    perimetro: strs(v.perimetro),
    endpoint: str(v.endpoint) || undefined,
    model: str(v.model),
    compiti: v.compiti.filter(isObj).map((c, i) => ({
      n: num(c.n) || i + 1,
      tipo: str(c.tipo) || "recon",
      strumento: str(c.strumento),
      nodo: str(c.nodo),
      obiettivo: str(c.obiettivo),
      bersaglio: str(c.bersaglio) || undefined,
      da_gated: c.da_gated === true,
      policy: decisione(c.policy),
    })),
    recon: num(v.recon),
    offensivi: num(v.offensivi),
    memoria: Array.isArray(v.memoria)
      ? v.memoria.filter(isObj).map((m) => ({ id: str(m.id), kind: str(m.kind), punteggio: num(m.punteggio) }))
      : [],
    generate_calls: num(v.generate_calls),
    troncato: v.troncato === true,
    avvisi: strs(v.avvisi),
  };
}

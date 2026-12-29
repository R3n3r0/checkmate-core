// Le forme dei dati delle regole di policy: come il server le restituisce e le
// accetta, e la previsione della policy sui nodi di un workflow.

/** Esiti di una regola del form (gli ambiti, "consenti", hanno il loro form). */
export type RuleOutcome = "nega" | "approvazione";

/** Una regola come la restituisce GET /api/admin/policy/rules. */
export interface PolicyRule {
  /** ID della decisione: "db:<id>" o "env:VARIABILE:NOME". */
  id: string;
  /** ID della riga, per PUT e DELETE; assente per le regole env. */
  db_id?: number;
  source: "env" | "db";
  read_only: boolean;
  name: string;
  description: string;
  /** "*" per tutti i team, o il nome di un team. */
  team: string;
  except_teams: string[];
  secrets: string[];
  effects: string[];
  origins: string[];
  /** Finestre temporali nel testo canonico ("lun-ven 08:00-19:00 Europe/Rome"); vuoto = sempre. */
  windows?: string[];
  /** La regola vale fuori da tutte le finestre invece che dentro. */
  outside_windows?: boolean;
  include_shared: boolean;
  /** "nega", "approvazione" (il nodo aspetta un'approvazione), o "consenti" per un ambito autorizzato (con targets). */
  outcome: string;
  /** Bersagli di un ambito autorizzato, normalizzati; vuoto nelle regole "nega". */
  targets?: string[];
  enabled: boolean;
  created_by?: string;
  updated_by?: string;
  created_at?: string;
  updated_at?: string;
}

/** Corpo di POST e PUT /api/admin/policy/rules. */
export interface PolicyRuleRequest {
  name: string;
  description: string;
  team: string;
  except_teams: string[];
  secrets: string[];
  effects: string[];
  origins: string[];
  /** Solo nelle regole "nega" e "approvazione". */
  windows: string[];
  outside_windows: boolean;
  include_shared: boolean;
  outcome: RuleOutcome | "consenti";
  /** Solo nelle regole "consenti". */
  targets?: string[];
  enabled: boolean;
}

/** Decisione prevista su un nodo (GET /api/workflows/:id/policy). */
export interface NodePolicyPreview {
  node_id: number;
  node_name: string;
  plugin_id: string;
  esito: "consenti" | "nega" | "approvazione";
  regola: string;
  motivo: string;
  /** Consentito solo perché il team è in "registra": in "applica" sarebbe negato. */
  solo_registra?: boolean;
  /** Il nodo riceverà gli ambiti per le sue connessioni (netguard). */
  netguard?: "applica" | "registra";
}

export interface WorkflowPolicyPreview {
  workflow_id: number;
  origine: string;
  items: NodePolicyPreview[];
}

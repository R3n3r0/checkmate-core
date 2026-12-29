// Playbook: un workflow esportato come file JSON (checkmate.workflow/v1),
// da scaricare, tenere in git e importare in un'altra istanza. Il server
// valida tutto all'import; qui si legge il file e si dà un errore chiaro
// prima di mandarlo.

import * as ep from "@/api/endpoints";
import { WORKFLOW_EXPORT_FORMAT, type WorkflowExport } from "@/api/types";

/** Limite del file da importare: un workflow vero sta in poche decine di KB. */
export const MAX_IMPORT_BYTES = 1 << 20;

/** Nome del file: <nome>.workflow.json, con solo caratteri sicuri. */
export function exportFileName(name: string): string {
  const base = name
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
  return `${base || "workflow"}.workflow.json`;
}

/** Legge il testo di un file da importare; ritorna il playbook o il motivo per cui non lo è. */
export function parseImport(text: string): { value?: WorkflowExport; error?: string } {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return { error: "Il file non è JSON valido" };
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) return { error: "Il file non contiene un workflow esportato" };
  const x = v as Partial<WorkflowExport>;
  if (x.format !== WORKFLOW_EXPORT_FORMAT) return { error: `Formato non riconosciuto: serve "${WORKFLOW_EXPORT_FORMAT}" (un file esportato da checkmate)` };
  if (typeof x.name !== "string" || !x.name.trim()) return { error: "Il workflow non ha un nome" };
  if (!Array.isArray(x.nodes) || !x.nodes.length) return { error: "Il workflow non ha nodi" };
  return { value: { format: x.format, name: x.name, params: Array.isArray(x.params) ? x.params : [], nodes: x.nodes, edges: Array.isArray(x.edges) ? x.edges : [] } };
}

/** Scarica il workflow salvato come <nome>.workflow.json. */
export async function downloadExport(id: number, name: string): Promise<void> {
  const x = await ep.exportWorkflow(id);
  const blob = new Blob([JSON.stringify(x, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = exportFileName(x.name || name);
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

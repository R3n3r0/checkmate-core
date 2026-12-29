import { request } from "../client";
import { isDemo } from "../mode";
import { demoFilter, findingQuery } from "./findings-demo";
import { demoOnly } from "./state";
import type { Finding, FindingFilters } from "../types";

const csvCell = (v: unknown) => {
  const s = v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export type ExportFormat = "csv" | "pdf" | "html";

/** Percorso dell'export nel formato dato, con i filtri correnti (senza paginazione). */
export function exportPath(f: FindingFilters, format: ExportFormat, title?: string): string {
  const { page: _p, size: _s, ...rest } = f;
  void _p;
  void _s;
  const base = format === "csv" ? "/api/findings/export.csv" : `/api/reports/findings.${format}`;
  const query = findingQuery(rest);
  const t = format !== "csv" && title?.trim() ? `${query ? "&" : "?"}title=${encodeURIComponent(title.trim())}` : "";
  return base + query + t;
}

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Scarica i finding con i filtri correnti: CSV, report PDF o report HTML.
 * Serve fetch + blob perché un semplice link non porterebbe il Bearer.
 */
export async function exportFindings(f: FindingFilters, format: ExportFormat, title?: string): Promise<void> {
  const day = new Date().toISOString().slice(0, 10);
  if (isDemo()) {
    if (format !== "csv") demoOnly();
    const cols: (keyof Finding)[] = [
      "id", "severity", "status", "asset", "kind", "key", "title", "port", "protocol", "first_seen", "last_seen", "resolved_at", "workflow_id", "host", "owner", "tags", "criticality",
      "triage_state", "triage_reason", "triage_expires_at", "assignee", "triage_updated_by", "triage_updated_at",
    ];
    const lines = [cols.join(","), ...demoFilter(f).map((x) => cols.map((c) => csvCell(x[c])).join(","))];
    saveBlob(new Blob([lines.join("\n") + "\n"], { type: "text/csv" }), `findings-${day}.csv`);
    return;
  }
  const r = await request(exportPath(f, format, title));
  saveBlob(await r.blob(), format === "csv" ? `findings-${day}.csv` : `findings-report-${day}.${format}`);
}

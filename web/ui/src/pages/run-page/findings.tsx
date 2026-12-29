// La sezione dei finding dell'esecuzione: filtri per gravità e testo, più la
// tabella dei finding trovati dai nodi del run.

import { Search } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { SeverityBadge } from "@/components/badges";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import type { RunFinding, RunSummaryResponse, Severity } from "@/api/types";
import { SEVERITIES, SEVERITY_LABEL } from "@/lib/severity";

const ALL = "__all__";

export function RunFindings({
  error,
  data,
  findings,
  nodeName,
  sev,
  setSev,
  text,
  setText,
}: {
  error: unknown;
  data?: RunSummaryResponse;
  findings: RunFinding[];
  nodeName: Map<number, string>;
  sev: Severity | "";
  setSev: (s: Severity | "") => void;
  text: string;
  setText: (t: string) => void;
}) {
  return (
    <section className="mb-6">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <h3 className="mr-auto text-sm font-semibold">Finding di questa esecuzione</h3>
        <Select value={sev || ALL} onValueChange={(v) => setSev(v === ALL ? "" : (v as Severity))}>
          <SelectTrigger className="h-8 w-36" aria-label="Gravità">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Ogni gravità</SelectItem>
            {SEVERITIES.map((s) => (
              <SelectItem key={s} value={s}>
                {SEVERITY_LABEL[s]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <div className="relative">
          <Search className="absolute top-2 left-2 size-4 text-muted-foreground" />
          <Input className="h-8 w-56 pl-8" placeholder="Titolo, asset, tipo" value={text} onChange={(e) => setText(e.target.value)} aria-label="Cerca nei finding" />
        </div>
      </div>
      {error ? (
        <ErrorState error={error} />
      ) : !data ? (
        <RowsSkeleton rows={4} />
      ) : !data.findings.length ? (
        <EmptyState title="Nessun finding">I nodi di questa esecuzione non hanno riportato problemi.</EmptyState>
      ) : (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-3">Gravità</TableHead>
                <TableHead>Titolo</TableHead>
                <TableHead className="hidden md:table-cell">Asset</TableHead>
                <TableHead className="hidden pr-3 lg:table-cell">Trovato da</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {findings.map((f) => (
                <TableRow key={f.fingerprint}>
                  <TableCell className="pl-3">
                    <SeverityBadge severity={f.severity} />
                  </TableCell>
                  <TableCell className="max-w-md">
                    <div className="truncate" title={f.title}>{f.title}</div>
                    <div className="font-mono text-[11px] text-muted-foreground">{f.kind}</div>
                  </TableCell>
                  <TableCell className="hidden max-w-xs truncate font-mono text-xs md:table-cell" title={f.asset}>
                    {f.asset}
                  </TableCell>
                  <TableCell className="hidden pr-3 text-xs text-muted-foreground lg:table-cell">
                    {f.node_id ? (nodeName.get(f.node_id) ?? `nodo #${f.node_id}`) : "—"}
                  </TableCell>
                </TableRow>
              ))}
              {!findings.length && (
                <TableRow>
                  <TableCell colSpan={4} className="py-6 text-center text-sm text-muted-foreground">
                    Nessun finding con questi filtri.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
          {data.truncated && <p className="border-t px-3 py-2 text-xs text-muted-foreground">Elenco troncato: i finding completi sono nella pagina Finding.</p>}
        </div>
      )}
    </section>
  );
}

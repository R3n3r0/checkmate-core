// Corpo dei risultati: stati di errore/caricamento/vuoto e, secondo la vista,
// la tabella per host (gruppi) o la tabella piatta dei finding.

import type { Dispatch, SetStateAction } from "react";
import { Table, TableBody, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Checkbox } from "@/components/ui/checkbox";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import type { useFindingHosts, useFindings } from "@/hooks/api";
import type { FindingFilters } from "@/api/types";
import { hostFilterValue, NO_HOST } from "@/lib/hosts";
import { cn } from "@/lib/utils";
import { groupState, type Selection } from "./selection";
import { FindingRow } from "./finding-row";
import { HostGroup } from "./host-group";

interface FindingsResultsProps {
  grouped: boolean;
  q: ReturnType<typeof useFindings>;
  hq: ReturnType<typeof useFindingHosts>;
  sel: Selection | null;
  filters: FindingFilters;
  hasFilters: boolean;
  toggled: Record<string, boolean>;
  setToggled: Dispatch<SetStateAction<Record<string, boolean>>>;
  groupsOpenByDefault: boolean;
  openFinding: (id: number) => void;
  update: (patch: Record<string, string | number | undefined>) => void;
}

export function FindingsResults({ grouped, q, hq, sel, filters, hasFilters, toggled, setToggled, groupsOpenByDefault, openFinding, update }: FindingsResultsProps) {
  const list = grouped ? hq : q;
  const pageIds = q.data?.items.map((f) => f.id) ?? [];

  if (list.error) return <ErrorState error={list.error} onRetry={() => list.refetch()} className="m-3" />;
  if (!list.data)
    return (
      <div className="p-3">
        <RowsSkeleton rows={8} />
      </div>
    );
  if (!list.data.items.length)
    return (
      <EmptyState title="Nessun finding" className="m-3">
        {filters.overdue
          ? "Nessun finding aperto è oltre la scadenza SLA."
          : hasFilters
            ? "Nessun finding corrisponde ai filtri."
            : "Nessun finding attivo: le scansioni non ne hanno ancora prodotti, o sono tutti rischi accettati e falsi positivi (filtro «Ogni triage»)."}
      </EmptyState>
    );

  if (grouped && hq.data)
    return (
      <Table>
        <TableHeader>
          <TableRow>
            {sel && <TableHead className="w-8" />}
            <TableHead className="w-28 pl-4">Gravità</TableHead>
            <TableHead>Titolo</TableHead>
            <TableHead className="hidden md:table-cell">Endpoint</TableHead>
            <TableHead className="hidden lg:table-cell">Tipo</TableHead>
            <TableHead className="hidden sm:table-cell">Stato</TableHead>
            <TableHead className="hidden md:table-cell">Scadenza</TableHead>
            <TableHead className="hidden pr-4 text-right sm:table-cell">Ultima vista</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody className={cn(hq.isPlaceholderData && "opacity-60")}>
          {hq.data.items.map((h) => (
            <HostGroup
              key={h.host || NO_HOST}
              h={h}
              filters={filters}
              open={toggled[h.host] ?? groupsOpenByDefault}
              onToggle={() => setToggled((t) => ({ ...t, [h.host]: !(t[h.host] ?? groupsOpenByDefault) }))}
              onFilter={() => update({ host: hostFilterValue(h.host) })}
              onFilterMeta={(patch) => update(patch)}
              onOpenFinding={openFinding}
              sel={sel}
            />
          ))}
        </TableBody>
      </Table>
    );

  if (q.data)
    return (
      <Table>
        <TableHeader>
          <TableRow>
            {sel && (
              <TableHead className="w-8 pr-0 pl-3">
                {pageIds.length > 0 && (
                  <Checkbox checked={groupState(pageIds, sel)} onCheckedChange={(c) => sel.set(pageIds, c === true)} aria-label="Seleziona i finding della pagina" />
                )}
              </TableHead>
            )}
            <TableHead className="w-28 pl-4">Gravità</TableHead>
            <TableHead>Titolo</TableHead>
            <TableHead className="hidden md:table-cell">Asset</TableHead>
            <TableHead className="hidden lg:table-cell">Tipo</TableHead>
            <TableHead className="hidden sm:table-cell">Stato</TableHead>
            <TableHead className="hidden md:table-cell">Scadenza</TableHead>
            <TableHead className="hidden pr-4 text-right sm:table-cell">Ultima vista</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody className={cn(q.isPlaceholderData && "opacity-60")}>
          {q.data.items.map((f) => (
            <FindingRow key={f.id} f={f} grouped={false} onOpen={() => openFinding(f.id)} sel={sel} />
          ))}
        </TableBody>
      </Table>
    );

  return null;
}

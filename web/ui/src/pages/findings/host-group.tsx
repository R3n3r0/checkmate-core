// Un gruppo della vista per host: l'intestazione (proprietario, tag, criticità,
// gravità, triage, endpoint) e, se aperto, i suoi finding.

import { ChevronDown, ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { TableCell, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { CriticalityBadge, OwnerTagChips, SeverityStrip, TriageStrip } from "@/components/badges";
import { ErrorState, RowsSkeleton } from "@/components/states";
import { useFindings } from "@/hooks/api";
import type { FindingFilters, HostSummary } from "@/api/types";
import { endpointsLabel, hostFilterValue, hostLabel } from "@/lib/hosts";
import { formatDate, timeAgo } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { COLUMNS, groupState, type Selection } from "./selection";
import { FindingRow, SelectCell } from "./finding-row";

// Finding caricati dentro un gruppo aperto; oltre si passa al filtro sull'host.
const GROUP_SIZE = 50;

export function HostGroup({
  h,
  filters,
  open,
  onToggle,
  onFilter,
  onFilterMeta,
  onOpenFinding,
  sel,
}: {
  h: HostSummary;
  filters: FindingFilters;
  open: boolean;
  onToggle: () => void;
  onFilter: () => void;
  onFilterMeta: (patch: { owner?: string; tag?: string }) => void;
  onOpenFinding: (id: number) => void;
  sel: Selection | null;
}) {
  const t = useT();
  const q = useFindings({ ...filters, host: hostFilterValue(h.host), page: 1, size: GROUP_SIZE }, open);
  const more = q.data ? q.data.total - q.data.items.length : 0;
  const cols = COLUMNS + (sel ? 1 : 0);
  // La casella del gruppo seleziona i finding caricati, cioè quelli mostrati
  // con il gruppo aperto.
  const loaded = open && q.data ? q.data.items.map((f) => f.id) : [];
  return (
    <>
      <TableRow className="cursor-pointer bg-muted/40 hover:bg-muted/60" onClick={onToggle} aria-expanded={open}>
        {sel && (loaded.length ? <SelectCell checked={groupState(loaded, sel)} onChange={(on) => sel.set(loaded, on)} label={t("fnd.selectHostFindings", { host: hostLabel(h.host) })} /> : <TableCell className="w-8" />)}
        <TableCell colSpan={COLUMNS} className="py-1.5 pl-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            {open ? <ChevronDown className="size-4 text-muted-foreground" /> : <ChevronRight className="size-4 text-muted-foreground" />}
            <button
              type="button"
              className="font-mono text-sm font-medium hover:underline"
              title={h.host ? t("fnd.showOnlyHost") : t("fnd.showOnlyNoHost")}
              onClick={(e) => {
                e.stopPropagation();
                onFilter();
              }}
            >
              {hostLabel(h.host)}
            </button>
            {!h.host && <span className="text-xs text-muted-foreground">{t("fnd.nonHostAssets")}</span>}
            <CriticalityBadge criticality={h.criticality} />
            <SeverityStrip by={h.by_severity} />
            <TriageStrip by={h.by_triage} />
            <OwnerTagChips owner={h.owner} tags={h.tags} onOwner={(owner) => onFilterMeta({ owner })} onTag={(tag) => onFilterMeta({ tag })} />
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="text-xs text-muted-foreground underline decoration-dotted underline-offset-2">{endpointsLabel(h.endpoints_total)}</span>
              </TooltipTrigger>
              <TooltipContent className="max-w-md">
                <ul className="space-y-0.5 font-mono">
                  {h.endpoints.map((e) => (
                    <li key={e} className="break-all">
                      {e}
                    </li>
                  ))}
                </ul>
                {h.endpoints_total > h.endpoints.length && <div className="mt-1">{t("fnd.moreEndpoints", { n: h.endpoints_total - h.endpoints.length })}</div>}
              </TooltipContent>
            </Tooltip>
            <span className="ml-auto pr-2 text-xs text-muted-foreground" title={formatDate(h.last_seen)}>
              {t("fnd.findingsCount", { n: h.open })} · {timeAgo(h.last_seen)}
            </span>
          </div>
        </TableCell>
      </TableRow>
      {open &&
        (q.error ? (
          <TableRow>
            <TableCell colSpan={cols}>
              <ErrorState error={q.error} onRetry={() => q.refetch()} />
            </TableCell>
          </TableRow>
        ) : !q.data ? (
          <TableRow>
            <TableCell colSpan={cols} className="pl-10">
              <RowsSkeleton rows={Math.min(h.open, 3)} />
            </TableCell>
          </TableRow>
        ) : (
          <>
            {q.data.items.map((f) => (
              <FindingRow key={f.id} f={f} grouped onOpen={() => onOpenFinding(f.id)} sel={sel} />
            ))}
            {more > 0 && (
              <TableRow>
                <TableCell colSpan={cols} className="pl-10">
                  <Button variant="link" size="sm" className="h-auto p-0 text-xs" onClick={onFilter}>
                    {t("fnd.moreFindings", { n: more })}
                  </Button>
                </TableCell>
              </TableRow>
            )}
          </>
        ))}
    </>
  );
}

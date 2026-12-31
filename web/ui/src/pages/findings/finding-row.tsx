// Riga di un finding nella tabella e le celle di supporto (selezione, scadenza).

import { TableCell, TableRow } from "@/components/ui/table";
import { Checkbox } from "@/components/ui/checkbox";
import { FindingStatusBadge, OverdueBadge, SeverityBadge, TriageBadge } from "@/components/badges";
import type { Finding, Severity } from "@/api/types";
import { assetRest } from "@/lib/hosts";
import { formatDate, timeAgo } from "@/lib/format";
import { dueInfo } from "@/lib/sla";
import { expiryText } from "@/lib/triage";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";
import type { Selection } from "./selection";

/** Cella con la casella di selezione; il clic non apre il dettaglio. */
export function SelectCell({ checked, onChange, label }: { checked: boolean | "indeterminate"; onChange: (on: boolean) => void; label: string }) {
  return (
    <TableCell className="w-8 pr-0 pl-3" onClick={(e) => e.stopPropagation()}>
      <Checkbox checked={checked} onCheckedChange={(c) => onChange(c === true)} aria-label={label} />
    </TableCell>
  );
}

/** Cella della scadenza: «In ritardo» oltre la scadenza, altrimenti quanto manca. */
function DueCell({ f }: { f: Finding }) {
  const t = useT();
  const d = dueInfo(f);
  if (!d) return <span className="text-muted-foreground">—</span>;
  const title = t("fnd.dueTitle", { date: formatDate(d.due), text: d.text });
  return d.overdue ? <OverdueBadge title={title} /> : <span title={title}>{d.text}</span>;
}

/**
 * Riga di un finding. Nella vista per host la colonna asset mostra solo ciò
 * che distingue l'asset dal suo host (":18765/"), o l'asset intero, attenuato,
 * se coincide con l'host o non lo contiene.
 */
export function FindingRow({ f, grouped, onOpen, sel }: { f: Finding; grouped: boolean; onOpen: () => void; sel: Selection | null }) {
  const t = useT();
  const rest = grouped ? assetRest(f.asset, f.host) : null;
  const port = f.port ? <span className="text-muted-foreground">:{f.port}</span> : null;
  const triageTitle =
    f.triage_state === "accepted_risk"
      ? `${t("fnd.acceptedRiskTitle", { expiry: expiryText(f.triage_expires_at) })}${f.triage_reason ? `: ${f.triage_reason}` : ""}`
      : f.triage_reason || undefined;
  return (
    <TableRow className="cursor-pointer" onClick={onOpen} data-state={sel?.has(f.id) ? "selected" : undefined}>
      {sel && <SelectCell checked={sel.has(f.id)} onChange={(on) => sel.set([f.id], on)} label={t("fnd.select", { title: f.title })} />}
      <TableCell className={cn("pl-4", grouped && !sel && "pl-10", grouped && sel && "pl-6")}>
        <SeverityBadge severity={f.severity as Severity} />
      </TableCell>
      <TableCell className="max-w-0 w-full">
        <div className="flex items-center gap-2">
          <span className="truncate font-medium">{f.title}</span>
          <TriageBadge state={f.triage_state} title={triageTitle} className="shrink-0" />
          {f.assignee && (
            <span className="hidden max-w-32 shrink-0 truncate text-xs text-muted-foreground lg:inline" title={t("fnd.assignedTo", { who: f.assignee })}>
              @{f.assignee}
            </span>
          )}
          {f.overdue && <OverdueBadge className="md:hidden" />}
        </div>
        <div className="truncate font-mono text-xs text-muted-foreground md:hidden">{f.asset}</div>
      </TableCell>
      <TableCell className="hidden max-w-64 truncate font-mono text-xs md:table-cell" title={f.asset}>
        {!grouped ? (
          <>
            {f.asset}
            {port}
          </>
        ) : rest ? (
          <>
            {rest}
            {port}
          </>
        ) : (
          <span className="text-muted-foreground">{f.asset}</span>
        )}
      </TableCell>
      <TableCell className="hidden text-xs text-muted-foreground lg:table-cell">{f.kind}</TableCell>
      <TableCell className="hidden sm:table-cell">
        <FindingStatusBadge status={f.status} />
      </TableCell>
      <TableCell className="hidden text-xs whitespace-nowrap text-muted-foreground md:table-cell">
        <DueCell f={f} />
      </TableCell>
      <TableCell className="hidden pr-4 text-right text-xs text-muted-foreground sm:table-cell" title={formatDate(f.last_seen)}>
        {timeAgo(f.last_seen)}
      </TableCell>
    </TableRow>
  );
}

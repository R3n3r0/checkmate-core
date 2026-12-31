import { Link } from "react-router";
import { Pencil } from "lucide-react";
import { Button } from "@/components/ui/button";
import { TableCell, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { CriticalityBadge, OwnerTagChips, SeverityBadge, SeverityStrip } from "@/components/badges";
import { TeamChip, useMyTeams } from "@/components/TeamField";
import { isCriticality, type AssetRow } from "@/lib/assets";
import { formatDate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";
import { StatusBadge } from "./status-badge";
import { StatusActions } from "./status-actions";
import { ClearMeta } from "./clear-meta";

export function ViewRow({ row, canWrite, onEdit, onFilter }: { row: AssetRow; canWrite: boolean; onEdit: () => void; onFilter: (patch: { tag?: string; owner?: string }) => void }) {
  const t = useT();
  const teams = useMyTeams();
  return (
    <TableRow className={cn(row.status === "excluded" && "opacity-60")}>
      <TableCell className="pl-4">
        <Link to={`/findings?host=${encodeURIComponent(row.host)}`} className="font-mono text-sm font-medium hover:underline" title={t("ha.hostFindingsTip")}>
          {row.host}
        </Link>
        {row.notes && <div className="max-w-64 truncate text-xs text-muted-foreground" title={row.notes}>{row.notes}</div>}
        {row.source && <div className="max-w-64 truncate text-[11px] text-muted-foreground" title={t("ha.foundBy", { src: row.source })}>{t("ha.from", { src: row.source })}</div>}
      </TableCell>
      <TableCell className="hidden sm:table-cell">
        {row.status ? (
          <div className="space-y-0.5">
            <StatusBadge status={row.status} />
            {row.last_seen && (
              <div className="text-[11px] whitespace-nowrap text-muted-foreground" title={t("ha.lastSeenTip", { date: formatDate(row.last_seen) })}>
                {t("ha.seenAgo", { ago: timeAgo(row.last_seen) })}
              </div>
            )}
          </div>
        ) : (
          <span className="text-xs text-muted-foreground" title={t("ha.hasFindingNotAsset")}>—</span>
        )}
      </TableCell>
      <TableCell>{isCriticality(row.criticality) ? <CriticalityBadge criticality={row.criticality} /> : <span className="text-xs text-muted-foreground">—</span>}</TableCell>
      <TableCell className="max-w-48">
        {(row.team || teams) && row.id ? <TeamChip team={row.team} className="mb-1" /> : null}
        {row.owner ? <OwnerTagChips owner={row.owner} onOwner={(owner) => onFilter({ owner })} /> : <span className="text-xs text-muted-foreground">—</span>}
      </TableCell>
      <TableCell>{row.tags.length ? <OwnerTagChips tags={row.tags} onTag={(tag) => onFilter({ tag })} /> : <span className="text-xs text-muted-foreground">—</span>}</TableCell>
      <TableCell className="hidden md:table-cell">
        {row.open > 0 ? (
          <span className="flex flex-wrap items-center gap-2">
            {row.max_severity && <SeverityBadge severity={row.max_severity} />}
            {Object.keys(row.by_severity).length ? <SeverityStrip by={row.by_severity} /> : <span className="text-xs tabular-nums text-muted-foreground">{t("ha.openN", { n: row.open })}</span>}
          </span>
        ) : (
          <span className="text-xs text-muted-foreground">{t("ha.noneLower")}</span>
        )}
      </TableCell>
      <TableCell className="pr-4 text-right whitespace-nowrap">
        {row.updated_at && (
          <Tooltip>
            <TooltipTrigger asChild>
              <span className="mr-1 hidden text-xs text-muted-foreground lg:inline">{timeAgo(row.updated_at)}</span>
            </TooltipTrigger>
            <TooltipContent>
              {t("ha.modifiedOn", { date: formatDate(row.updated_at) })}
              {row.updated_by && t("ha.modifiedBy", { who: row.updated_by })}
            </TooltipContent>
          </Tooltip>
        )}
        {canWrite && (
          <>
            {row.id > 0 && <StatusActions row={row} />}
            <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" onClick={onEdit} aria-label={t("ha.editMetaAria", { host: row.host })}>
              <Pencil />
            </Button>
            {row.id > 0 && <ClearMeta row={row} />}
          </>
        )}
      </TableCell>
    </TableRow>
  );
}

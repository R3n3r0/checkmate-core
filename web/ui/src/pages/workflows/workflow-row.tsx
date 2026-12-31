// Riga di un workflow nella tabella: flag «attivo», nome con metadati,
// conteggio nodi, ultimo aggiornamento e le azioni (esegui + menu).

import { Link } from "react-router";
import { CalendarClock, Download, History, Loader2, MoreHorizontal, Pencil, Play, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { TableCell, TableRow } from "@/components/ui/table";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { TeamChip } from "@/components/TeamField";
import type { WorkflowSummary } from "@/api/types";
import { timeAgo } from "@/lib/format";
import { useT } from "@/lib/i18n";

export function WorkflowRow({
  w,
  teams,
  running,
  togglePending,
  canWrite,
  readOnly,
  onToggle,
  onRun,
  onOpen,
  onTriggers,
  onRuns,
  onExport,
  onDelete,
}: {
  w: WorkflowSummary;
  teams: string[] | null;
  running: boolean;
  togglePending: boolean;
  canWrite: boolean;
  readOnly?: string;
  onToggle: (enabled: boolean) => void;
  onRun: () => void;
  onOpen: () => void;
  onTriggers: () => void;
  onRuns: () => void;
  onExport: () => void;
  onDelete: () => void;
}) {
  const t = useT();
  return (
    <TableRow>
      <TableCell className="pl-4">
        <Switch checked={w.enabled} disabled={togglePending || !canWrite} title={readOnly} onCheckedChange={onToggle} aria-label={t("wf.enableAria")} />
      </TableCell>
      <TableCell>
        <Link to={`/workflows/${w.id}`} className="font-medium hover:underline">
          {w.name}
        </Link>
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs text-muted-foreground">
          <span>
            #{w.id}
            {!!w.param_count && ` · ${w.param_count === 1 ? t("wf.params1", { n: w.param_count }) : t("wf.paramsN", { n: w.param_count })}`}
          </span>
          {(w.team || teams) && <TeamChip team={w.team} />}
        </div>
      </TableCell>
      <TableCell className="hidden tabular-nums sm:table-cell">{w.node_count}</TableCell>
      <TableCell className="hidden text-xs text-muted-foreground md:table-cell">{timeAgo(w.updated_at)}</TableCell>
      <TableCell className="pr-4 text-right">
        <div className="flex items-center justify-end gap-1">
          <Button variant="outline" size="sm" disabled={running || !canWrite} title={readOnly} onClick={onRun}>
            {running ? <Loader2 className="animate-spin" /> : <Play />} {t("wf.run")}
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" className="size-8" aria-label={t("wf.moreActions")}>
                <MoreHorizontal />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={onOpen}>
                <Pencil /> {t("wf.openEditor")}
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={onTriggers}>
                <CalendarClock /> {t("wf.triggers")}
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={onRuns}>
                <History /> {t("wf.runHistory")}
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={onExport}>
                <Download /> {t("wf.exportJson")}
              </DropdownMenuItem>
              {canWrite && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem variant="destructive" onSelect={onDelete}>
                    <Trash2 /> {t("common.delete")}
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </TableCell>
    </TableRow>
  );
}

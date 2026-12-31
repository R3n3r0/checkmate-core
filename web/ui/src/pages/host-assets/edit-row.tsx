import { useState } from "react";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { TableCell, TableRow } from "@/components/ui/table";
import { TeamField } from "@/components/TeamField";
import { useApiMutation } from "@/hooks/api";
import { createAsset, updateAsset } from "@/api/endpoints";
import type { AssetRequest, Criticality } from "@/api/types";
import { CRITICALITIES, CRITICALITY_KEY, assetFormError, normalizeOwner, parseTags, type AssetRow } from "@/lib/assets";
import { tr, useT } from "@/lib/i18n";
import { StatusBadge } from "./status-badge";

const NONE = "__none__";
const COLUMNS = 7;

interface Draft {
  host: string;
  owner: string;
  tags: string;
  criticality: Criticality | "";
  notes: string;
  /** undefined per un asset nuovo senza scelta: il server usa il team di default. */
  team?: string;
}

const draftOf = (r?: AssetRow): Draft => ({
  host: r?.host ?? "",
  owner: r?.owner ?? "",
  tags: (r?.tags ?? []).join(", "),
  criticality: r?.criticality ?? "",
  notes: r?.notes ?? "",
  team: r?.id ? (r.team ?? "") : undefined,
});

function requestOf(d: Draft): AssetRequest {
  const req: AssetRequest = { host: d.host.trim(), owner: normalizeOwner(d.owner), tags: parseTags(d.tags).tags, criticality: d.criticality, notes: d.notes.trim() };
  if (d.team !== undefined) req.team = d.team;
  return req;
}

/** La riga in modifica: host (solo per un host nuovo), proprietario, tag, criticità e, sotto, le note. */
export function EditRow({ row, onDone }: { row?: AssetRow; onDone: () => void }) {
  const t = useT();
  const [d, setD] = useState<Draft>(() => draftOf(row));
  const set = (patch: Partial<Draft>) => setD((x) => ({ ...x, ...patch }));
  const save = useApiMutation(
    (req: AssetRequest) => (row?.id ? updateAsset(row.id, req) : createAsset(req)),
    { invalidate: ["assets", "findings", "dashboard"], success: (a) => tr("ha.metaSaved", { host: a.host }) },
  );
  const error = assetFormError(d);
  const submit = () => {
    if (error) return;
    save.mutate(requestOf(d), { onSuccess: onDone });
  };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") onDone();
    if (e.key === "Enter" && !(e.target instanceof HTMLTextAreaElement)) {
      e.preventDefault();
      submit();
    }
  };
  return (
    <>
      <TableRow className="bg-muted/30 hover:bg-muted/30" onKeyDown={onKey}>
        <TableCell className="pl-4 align-top">
          {row ? (
            <span className="font-mono text-sm font-medium">{row.host}</span>
          ) : (
            <Input autoFocus aria-label={t("ha.hostAria")} className="h-8 font-mono" placeholder={t("ha.hostPh")} value={d.host} onChange={(e) => set({ host: e.target.value })} />
          )}
        </TableCell>
        <TableCell className="hidden align-top sm:table-cell">{row?.status ? <StatusBadge status={row.status} /> : <StatusBadge status="confirmed" />}</TableCell>
        <TableCell className="align-top">
          <Select value={d.criticality || NONE} onValueChange={(v) => set({ criticality: v === NONE ? "" : (v as Criticality) })}>
            <SelectTrigger className="h-8 w-32" aria-label={t("ha.critAria")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={NONE}>{t("ha.critUnassigned")}</SelectItem>
              {CRITICALITIES.map((c) => (
                <SelectItem key={c} value={c}>
                  {t(CRITICALITY_KEY[c])}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </TableCell>
        <TableCell className="align-top">
          <Input autoFocus={!!row} aria-label={t("ha.ownerAria")} className="h-8" placeholder={t("ha.ownerPh")} value={d.owner} onChange={(e) => set({ owner: e.target.value })} />
        </TableCell>
        <TableCell className="align-top">
          <Input aria-label={t("ha.tagAria")} className="h-8 font-mono" placeholder={t("ha.tagPh")} value={d.tags} onChange={(e) => set({ tags: e.target.value })} />
        </TableCell>
        <TableCell className="hidden align-top text-xs text-muted-foreground md:table-cell">{row?.open ? t("ha.openN", { n: row.open }) : "—"}</TableCell>
        <TableCell className="pr-4 text-right align-top">
          <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" onClick={onDone} aria-label={t("ha.cancelAria")}>
            <X />
          </Button>
        </TableCell>
      </TableRow>
      <TableRow className="bg-muted/30 hover:bg-muted/30" onKeyDown={onKey}>
        <TableCell colSpan={COLUMNS} className="px-4 pt-0 pb-3">
          <div className="flex flex-wrap items-end gap-3">
            <Textarea aria-label={t("ha.notesAria")} className="min-h-16 flex-1 text-sm" placeholder={t("ha.notesPh")} value={d.notes} onChange={(e) => set({ notes: e.target.value })} />
            <TeamField value={d.team} onChange={(team) => set({ team })} />
            <div className="flex flex-col items-end gap-1">
              {error && d.host.trim() && <span className="text-xs text-sev-critical">{error}</span>}
              <div className="flex gap-2">
                <Button variant="ghost" size="sm" onClick={onDone}>
                  {t("common.cancel")}
                </Button>
                <Button size="sm" disabled={!!error || save.isPending} onClick={submit}>
                  {t("common.save")}
                </Button>
              </div>
            </div>
          </div>
        </TableCell>
      </TableRow>
    </>
  );
}

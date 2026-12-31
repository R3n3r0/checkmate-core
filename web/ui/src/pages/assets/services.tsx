// Tab servizi dell'inventario e dialogo di modifica/creazione.

import { useState } from "react";
import { Pencil } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useApiMutation, usePermissions, useServices } from "@/hooks/api";
import { services } from "@/api/endpoints";
import type { Service } from "@/api/types";
import { formatDate } from "@/lib/format";
import { tr, useT } from "@/lib/i18n";
import { ConfirmDelete, Field } from "./confirm-delete";

export function ServiceDialog({ svc, open, onOpenChange }: { svc?: Service; open: boolean; onOpenChange: (o: boolean) => void }) {
  const t = useT();
  const [name, setName] = useState(svc?.name ?? "");
  const [regex, setRegex] = useState(svc?.regex ?? "");
  const save = useApiMutation(
    () => (svc ? services.update(svc.id, { name, regex }) : services.create({ name: name.trim(), regex })),
    { invalidate: ["services"], success: svc ? tr("asset.svc.updated") : tr("asset.svc.created") },
  );
  let badRegex = false;
  try {
    new RegExp(regex);
  } catch {
    badRegex = true;
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{svc ? t("asset.svc.edit") : t("asset.svc.new")}</DialogTitle>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(undefined, { onSuccess: () => onOpenChange(false) });
          }}
        >
          <Field label={t("asset.svc.name")}>
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="ssh" />
          </Field>
          <Field label={t("asset.svc.bannerRegex")}>
            <Input value={regex} aria-invalid={badRegex} onChange={(e) => setRegex(e.target.value)} placeholder="^SSH-2\.0-" className="font-mono" />
          </Field>
          <DialogFooter>
            <Button type="submit" disabled={save.isPending || !name.trim() || !regex}>
              {t("common.save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function ServicesTab({ filter }: { filter: string }) {
  const t = useT();
  const q = useServices();
  const [edit, setEdit] = useState<Service | null>(null);
  const { write } = usePermissions();
  const del = useApiMutation((id: number) => services.remove(id), { invalidate: ["services"], success: tr("asset.svc.deleted") });
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data) return <RowsSkeleton />;
  const rows = q.data.filter((s) => `${s.name} ${s.regex}`.toLowerCase().includes(filter));
  if (!rows.length) return <EmptyState title={t("asset.none.services")} />;
  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="pl-4">{t("asset.col.name")}</TableHead>
            <TableHead>{t("asset.col.regex")}</TableHead>
            <TableHead className="hidden md:table-cell">{t("asset.col.updated")}</TableHead>
            <TableHead className="w-24" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((s) => (
            <TableRow key={s.id}>
              <TableCell className="pl-4 font-medium">{s.name}</TableCell>
              <TableCell className="font-mono text-xs">{s.regex}</TableCell>
              <TableCell className="hidden text-xs text-muted-foreground md:table-cell">{formatDate(s.updated_at)}</TableCell>
              <TableCell className="text-right">
                {write && (
                  <>
                    <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" onClick={() => setEdit(s)} aria-label={t("common.edit")}>
                      <Pencil />
                    </Button>
                    <ConfirmDelete what={t("asset.whatService", { name: s.name })} onConfirm={() => del.mutate(s.id)} pending={del.isPending} />
                  </>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {edit && <ServiceDialog key={edit.id} svc={edit} open onOpenChange={(o) => !o && setEdit(null)} />}
    </>
  );
}

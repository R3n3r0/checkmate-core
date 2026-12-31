// Tab host dell'inventario e dialogo di modifica/creazione.

import { useState } from "react";
import { Pencil } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useApiMutation, useHosts, usePermissions, usePortEnables } from "@/hooks/api";
import { hosts } from "@/api/endpoints";
import type { Host } from "@/api/types";
import { formatDate } from "@/lib/format";
import { tr, useT } from "@/lib/i18n";
import { ConfirmDelete, Field } from "./confirm-delete";

export function HostDialog({ host, open, onOpenChange }: { host?: Host; open: boolean; onOpenChange: (o: boolean) => void }) {
  const t = useT();
  const [ip, setIp] = useState(host?.ip ?? "");
  const [alias, setAlias] = useState(host?.alias ?? "");
  const save = useApiMutation(
    () => (host ? hosts.update(host.id, { alias }) : hosts.create({ ip: ip.trim(), alias: alias.trim() })),
    { invalidate: ["hosts", "dashboard"], success: host ? tr("asset.host.updated") : tr("asset.host.created") },
  );
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{host ? t("asset.host.edit") : t("asset.host.new")}</DialogTitle>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(undefined, { onSuccess: () => onOpenChange(false) });
          }}
        >
          {/* L'IP non si modifica: l'API di update accetta solo l'alias. */}
          <Field label={t("asset.host.ip")}>
            <Input value={ip} disabled={!!host} onChange={(e) => setIp(e.target.value)} placeholder="10.0.0.1" className="font-mono" />
          </Field>
          <Field label={t("asset.host.alias")}>
            <Input value={alias} onChange={(e) => setAlias(e.target.value)} placeholder="gw-milano-01" />
          </Field>
          <DialogFooter>
            <Button type="submit" disabled={save.isPending || !alias.trim() || (!host && !ip.trim())}>
              {t("common.save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function HostsTab({ filter }: { filter: string }) {
  const t = useT();
  const q = useHosts();
  const ports = usePortEnables();
  const [edit, setEdit] = useState<Host | null>(null);
  const { write } = usePermissions();
  const del = useApiMutation((id: number) => hosts.remove(id), { invalidate: ["hosts", "dashboard"], success: tr("asset.host.deleted") });
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data) return <RowsSkeleton />;
  const rows = q.data.filter((h) => `${h.ip} ${h.alias}`.toLowerCase().includes(filter));
  if (!rows.length) return <EmptyState title={t("asset.none.hosts")} />;
  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="pl-4">{t("asset.col.alias")}</TableHead>
            <TableHead>{t("asset.col.ip")}</TableHead>
            <TableHead className="hidden sm:table-cell">{t("asset.col.portsEnabled")}</TableHead>
            <TableHead className="hidden md:table-cell">{t("asset.col.updated")}</TableHead>
            <TableHead className="w-24" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((h) => (
            <TableRow key={h.id}>
              <TableCell className="pl-4 font-medium">{h.alias}</TableCell>
              <TableCell className="font-mono text-xs">{h.ip}</TableCell>
              <TableCell className="hidden font-mono text-xs text-muted-foreground sm:table-cell">
                {(ports.data ?? [])
                  .filter((p) => p.host_id === h.id)
                  .map((p) => p.port)
                  .sort((a, b) => a - b)
                  .join(", ") || "—"}
              </TableCell>
              <TableCell className="hidden text-xs text-muted-foreground md:table-cell">{formatDate(h.updated_at)}</TableCell>
              <TableCell className="text-right">
                {write && (
                  <>
                    <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" onClick={() => setEdit(h)} aria-label={t("common.edit")}>
                      <Pencil />
                    </Button>
                    <ConfirmDelete what={t("asset.whatHost", { alias: h.alias })} onConfirm={() => del.mutate(h.id)} pending={del.isPending} />
                  </>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {edit && <HostDialog key={edit.id} host={edit} open onOpenChange={(o) => !o && setEdit(null)} />}
    </>
  );
}

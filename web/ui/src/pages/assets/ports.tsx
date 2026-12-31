// Tab porte abilitate dell'inventario e dialogo di modifica/creazione.

import { useState } from "react";
import { Pencil } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useApiMutation, useHosts, usePermissions, usePortEnables, useServices } from "@/hooks/api";
import { portEnables } from "@/api/endpoints";
import type { PortEnable } from "@/api/types";
import { tr, useT } from "@/lib/i18n";
import { ConfirmDelete, Field } from "./confirm-delete";

const NONE = "__none__";

export function PortDialog({ pe, open, onOpenChange }: { pe?: PortEnable; open: boolean; onOpenChange: (o: boolean) => void }) {
  const t = useT();
  const hq = useHosts();
  const sq = useServices();
  const [port, setPort] = useState(pe ? String(pe.port) : "");
  const [hostId, setHostId] = useState(pe ? String(pe.host_id) : "");
  const [svcId, setSvcId] = useState(pe?.service_id ? String(pe.service_id) : NONE);
  const body = () => ({ port: Number(port), host_id: Number(hostId), service_id: svcId === NONE ? null : Number(svcId) });
  const save = useApiMutation(() => (pe ? portEnables.update(pe.id, body()) : portEnables.create(body())), {
    invalidate: ["ports"],
    success: pe ? tr("asset.port.updated") : tr("asset.port.created"),
  });
  const n = Number(port);
  const valid = Number.isInteger(n) && n > 0 && n < 65536 && hostId;
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{pe ? t("asset.port.edit") : t("asset.port.new")}</DialogTitle>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(undefined, { onSuccess: () => onOpenChange(false) });
          }}
        >
          <Field label={t("asset.port.host")}>
            <Select value={hostId} onValueChange={setHostId}>
              <SelectTrigger className="w-full">
                <SelectValue placeholder={t("asset.port.chooseHost")} />
              </SelectTrigger>
              <SelectContent>
                {(hq.data ?? []).map((h) => (
                  <SelectItem key={h.id} value={String(h.id)}>
                    {h.alias} · {h.ip}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <Field label={t("asset.port.port")}>
            <Input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} placeholder="443" />
          </Field>
          <Field label={t("asset.port.expectedService")}>
            <Select value={svcId} onValueChange={setSvcId}>
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={NONE}>—</SelectItem>
                {(sq.data ?? []).map((s) => (
                  <SelectItem key={s.id} value={String(s.id)}>
                    {s.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <DialogFooter>
            <Button type="submit" disabled={save.isPending || !valid}>
              {t("common.save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function PortsTab({ filter }: { filter: string }) {
  const t = useT();
  const q = usePortEnables();
  const hq = useHosts();
  const sq = useServices();
  const [edit, setEdit] = useState<PortEnable | null>(null);
  const { write } = usePermissions();
  const del = useApiMutation((id: number) => portEnables.remove(id), { invalidate: ["ports"], success: tr("asset.port.removed") });
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data) return <RowsSkeleton />;
  const host = (id: number) => hq.data?.find((h) => h.id === id);
  const svc = (id: number | null) => (id ? sq.data?.find((s) => s.id === id) : undefined);
  const rows = q.data.filter((p) => `${p.port} ${host(p.host_id)?.ip ?? ""} ${host(p.host_id)?.alias ?? ""} ${svc(p.service_id)?.name ?? ""}`.toLowerCase().includes(filter));
  if (!rows.length) return <EmptyState title={t("asset.none.ports")} />;
  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="pl-4">{t("asset.col.host")}</TableHead>
            <TableHead>{t("asset.col.port")}</TableHead>
            <TableHead>{t("asset.col.service")}</TableHead>
            <TableHead className="w-24" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((p) => {
            const h = host(p.host_id);
            return (
              <TableRow key={p.id}>
                <TableCell className="pl-4">
                  <div className="font-medium">{h?.alias ?? `#${p.host_id}`}</div>
                  <div className="font-mono text-xs text-muted-foreground">{h?.ip}</div>
                </TableCell>
                <TableCell className="font-mono">{p.port}</TableCell>
                <TableCell className="text-sm">{svc(p.service_id)?.name ?? <span className="text-muted-foreground">—</span>}</TableCell>
                <TableCell className="text-right">
                  {write && (
                    <>
                      <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" onClick={() => setEdit(p)} aria-label={t("common.edit")}>
                        <Pencil />
                      </Button>
                      <ConfirmDelete what={t("asset.whatPort", { port: p.port })} onConfirm={() => del.mutate(p.id)} pending={del.isPending} />
                    </>
                  )}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
      {edit && <PortDialog key={edit.id} pe={edit} open onOpenChange={(o) => !o && setEdit(null)} />}
    </>
  );
}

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
import { ConfirmDelete, Field } from "./confirm-delete";

export function ServiceDialog({ svc, open, onOpenChange }: { svc?: Service; open: boolean; onOpenChange: (o: boolean) => void }) {
  const [name, setName] = useState(svc?.name ?? "");
  const [regex, setRegex] = useState(svc?.regex ?? "");
  const save = useApiMutation(
    () => (svc ? services.update(svc.id, { name, regex }) : services.create({ name: name.trim(), regex })),
    { invalidate: ["services"], success: svc ? "Servizio aggiornato" : "Servizio creato" },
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
          <DialogTitle>{svc ? "Modifica servizio" : "Nuovo servizio"}</DialogTitle>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(undefined, { onSuccess: () => onOpenChange(false) });
          }}
        >
          <Field label="Nome">
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="ssh" />
          </Field>
          <Field label="Regex del banner">
            <Input value={regex} aria-invalid={badRegex} onChange={(e) => setRegex(e.target.value)} placeholder="^SSH-2\.0-" className="font-mono" />
          </Field>
          <DialogFooter>
            <Button type="submit" disabled={save.isPending || !name.trim() || !regex}>
              Salva
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function ServicesTab({ filter }: { filter: string }) {
  const q = useServices();
  const [edit, setEdit] = useState<Service | null>(null);
  const { write } = usePermissions();
  const del = useApiMutation((id: number) => services.remove(id), { invalidate: ["services"], success: "Servizio eliminato" });
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data) return <RowsSkeleton />;
  const rows = q.data.filter((s) => `${s.name} ${s.regex}`.toLowerCase().includes(filter));
  if (!rows.length) return <EmptyState title="Nessun servizio" />;
  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="pl-4">Nome</TableHead>
            <TableHead>Regex</TableHead>
            <TableHead className="hidden md:table-cell">Aggiornato</TableHead>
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
                    <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" onClick={() => setEdit(s)} aria-label="Modifica">
                      <Pencil />
                    </Button>
                    <ConfirmDelete what={`il servizio ${s.name}`} onConfirm={() => del.mutate(s.id)} pending={del.isPending} />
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

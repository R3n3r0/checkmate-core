// Plugin installati: manifest, runtime, fiducia; esecuzione singola col form
// generato dallo schema; installazione (upload o repository) e
// disinstallazione. Con ADMIN_TOKEN queste ultime rispondono 401 al token
// operativo: il dialog del token mostra il messaggio del server e si riprova.

import { useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { Search, Upload } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useApiMutation, usePermissions, usePlugins } from "@/hooks/api";
import { denyReason } from "@/lib/permissions";
import { useMode } from "@/api/mode";
import { PluginDetail } from "@/features/plugins/PluginDetail";
import { CapabilitiesDialog } from "@/features/plugins/CapabilitiesDialog";
import * as ep from "@/api/endpoints";
import type { Plugin } from "@/api/types";
import { ExecuteSheet } from "./plugins/execute-sheet";
import { InstallDialog } from "./plugins/install-dialog";
import { PluginCard } from "./plugins/plugin-card";
import { UninstallDialog } from "./plugins/uninstall-dialog";

export default function Plugins() {
  const q = usePlugins();
  const mode = useMode();
  const [sp, setSp] = useSearchParams();
  const [filter, setFilter] = useState("");
  const [cat, setCat] = useState("__all__");
  const [installing, setInstalling] = useState(false);
  const [removing, setRemoving] = useState<Plugin | null>(null);
  const [detail, setDetail] = useState<string | null>(null);
  const [caps, setCaps] = useState<string | null>(null);
  const uninstall = useApiMutation((id: string) => ep.uninstallPlugin(id), { invalidate: ["plugins", "dashboard"], success: "Plugin disinstallato" });
  const perms = usePermissions();
  const writeDenied = denyReason(perms, "write");
  const manageDenied = denyReason(perms, "managePlugins");

  const execId = sp.get("p");
  // Eseguire un plugin è una POST: a un viewer il pannello non si apre.
  const execPlugin = (perms.write && q.data?.find((p) => p.id === execId)) || null;
  const cats = useMemo(() => [...new Set((q.data ?? []).map((p) => p.manifest?.category).filter(Boolean))].sort() as string[], [q.data]);
  const list = (q.data ?? []).filter((p) => {
    const m = p.manifest;
    if (cat !== "__all__" && m?.category !== cat) return false;
    const s = filter.trim().toLowerCase();
    return !s || `${p.id} ${m?.description ?? ""}`.toLowerCase().includes(s);
  });

  return (
    <>
      <PageHeader
        title="Plugin"
        description="Moduli caricati nel registry: eseguibili da soli o come nodi di un workflow."
        actions={
          <span title={mode === "demo" ? "Non disponibile in modalità demo" : manageDenied}>
            <Button size="sm" onClick={() => setInstalling(true)} disabled={mode === "demo" || !perms.managePlugins}>
              <Upload /> Installa
            </Button>
          </span>
        }
      />
      <div className="mb-4 flex flex-wrap gap-2">
        <div className="relative min-w-48 flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input className="pl-8" placeholder="Cerca plugin…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </div>
        <Select value={cat} onValueChange={setCat}>
          <SelectTrigger className="w-44">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">Ogni categoria</SelectItem>
            {cats.map((c) => (
              <SelectItem key={c} value={c}>
                {c}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : !q.data ? (
        <RowsSkeleton />
      ) : !list.length ? (
        <EmptyState title="Nessun plugin">Installane uno con «Installa», o via POST /api/plugins/install.</EmptyState>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {list.map((p) => (
            <PluginCard
              key={p.id}
              p={p}
              perms={perms}
              mode={mode}
              writeDenied={writeDenied}
              manageDenied={manageDenied}
              onDetail={() => setDetail(p.id)}
              onCaps={() => setCaps(p.id)}
              onExec={() => setSp({ p: p.id })}
              onRemove={() => setRemoving(p)}
            />
          ))}
        </div>
      )}

      <ExecuteSheet plugin={execPlugin} onClose={() => setSp({})} />
      <PluginDetail pluginId={detail} plugins={q.data ?? []} onClose={() => setDetail(null)} />
      <CapabilitiesDialog pluginId={caps} onClose={() => setCaps(null)} />
      {installing && <InstallDialog open onOpenChange={setInstalling} />}
      <UninstallDialog
        plugin={removing}
        onClose={() => setRemoving(null)}
        onConfirm={() => {
          if (removing) uninstall.mutate(removing.id);
          setRemoving(null);
        }}
      />
    </>
  );
}

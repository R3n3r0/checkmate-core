// Asset: gli host dei finding con i loro metadati (proprietario, tag,
// criticità, note). Unisce gli host con finding aperti
// (GET /api/findings/hosts) a quelli che hanno solo i metadati
// (GET /api/assets). Operator e admin li modificano in linea: la riga
// diventa un form, le note in una riga sotto.
//
// È anche l'inventario: i run aggiungono gli host che vedono come
// «scoperti», da confermare (solo i confermati entrano nei trigger sugli
// asset) o da escludere.

import { useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { Plus } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useAssets, useFindingHosts, usePermissions } from "@/hooks/api";
import { assetFacets, countDiscovered, filterAssetRows, mergeAssetRows } from "@/lib/assets";
import { denyReason } from "@/lib/permissions";
import { cn } from "@/lib/utils";
import { EditRow } from "./host-assets/edit-row";
import { ViewRow } from "./host-assets/view-row";
import { FilterBar } from "./host-assets/filter-bar";

const ALL = "__all__";
// Gli host con finding aperti si leggono in una pagina sola, la più grande
// che il server concede.
const HOSTS_PAGE = 500;

export default function HostAssets() {
  const [sp, setSp] = useSearchParams();
  const perms = usePermissions();
  const assets = useAssets();
  const hosts = useFindingHosts({ status: "open", page: 1, size: HOSTS_PAGE });
  // La riga in modifica: l'host, o "" per un host nuovo; null nessuna.
  const [editing, setEditing] = useState<string | null>(null);

  const filter = {
    search: sp.get("search") ?? "",
    tag: sp.get("tag") ?? "",
    owner: sp.get("owner") ?? "",
    criticality: sp.get("criticality") ?? "",
    status: sp.get("status") ?? "",
  };
  const update = (patch: Record<string, string | undefined>) => {
    const next = new URLSearchParams(sp);
    for (const [k, v] of Object.entries(patch)) {
      if (!v || v === ALL) next.delete(k);
      else next.set(k, v);
    }
    setSp(next, { replace: true });
  };

  const all = useMemo(() => (assets.data && hosts.data ? mergeAssetRows(hosts.data.items, assets.data) : null), [assets.data, hosts.data]);
  const facets = useMemo(() => assetFacets(all ?? []), [all]);
  const rows = all ? filterAssetRows(all, filter) : null;
  const hasFilters = !!(filter.search || filter.tag || filter.owner || filter.criticality || filter.status);
  const discovered = all ? countDiscovered(all) : 0;
  const error = assets.error ?? hosts.error;
  const truncated = (hosts.data?.total ?? 0) > (hosts.data?.items.length ?? 0);

  return (
    <>
      <PageHeader
        title="Asset"
        description="L'inventario: gli host trovati dai run e quelli inseriti a mano, con proprietario, tag e criticità."
        actions={
          <Tooltip>
            <TooltipTrigger asChild>
              <span>
                <Button size="sm" disabled={!perms.write || editing === ""} onClick={() => setEditing("")}>
                  <Plus /> Aggiungi host
                </Button>
              </span>
            </TooltipTrigger>
            <TooltipContent>{denyReason(perms, "write") ?? "Metadati per un host che non ha ancora finding aperti"}</TooltipContent>
          </Tooltip>
        }
      />

      <Card className="gap-0 p-0">
        <FilterBar filter={filter} facets={facets} discovered={discovered} hasFilters={hasFilters} onUpdate={update} onReset={() => setSp(new URLSearchParams(), { replace: true })} />

        {error ? (
          <ErrorState error={error} onRetry={() => (assets.error ? assets.refetch() : hosts.refetch())} className="m-3" />
        ) : !rows ? (
          <div className="p-3">
            <RowsSkeleton rows={8} />
          </div>
        ) : !rows.length && editing !== "" ? (
          <EmptyState title="Nessun host" className="m-3">
            {hasFilters
              ? "Nessun host corrisponde ai filtri."
              : "Gli host compaiono qui quando un run li vede (nei finding o fra i sottodomini e gli host scoperti), o quando li aggiungi a mano."}
          </EmptyState>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-4">Host</TableHead>
                <TableHead className="hidden w-28 sm:table-cell">Stato</TableHead>
                <TableHead className="w-36">Criticità</TableHead>
                <TableHead>Proprietario</TableHead>
                <TableHead>Tag</TableHead>
                <TableHead className="hidden md:table-cell">Finding aperti</TableHead>
                <TableHead className="w-36 pr-4" />
              </TableRow>
            </TableHeader>
            <TableBody className={cn((assets.isFetching || hosts.isFetching) && "opacity-80")}>
              {editing === "" && <EditRow onDone={() => setEditing(null)} />}
              {rows.map((r) =>
                editing === r.host ? (
                  <EditRow key={r.host} row={r} onDone={() => setEditing(null)} />
                ) : (
                  <ViewRow key={r.host} row={r} canWrite={perms.write} onEdit={() => setEditing(r.host)} onFilter={(patch) => update(patch)} />
                ),
              )}
            </TableBody>
          </Table>
        )}

        <div className="border-t px-4 py-2 text-xs text-muted-foreground">
          {rows ? `${rows.length} host` : " "}
          {truncated && ` · mostrati i ${hosts.data?.items.length} host con finding aperti più a rischio su ${hosts.data?.total}`}
        </div>
      </Card>
    </>
  );
}

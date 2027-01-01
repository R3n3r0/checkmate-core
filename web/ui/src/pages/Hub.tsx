// Workflow Hub: i playbook pronti all'uso. "Usa" importa il playbook come
// workflow e porta all'editor. Oggi sono i playbook gratuiti inclusi nel
// sistema (source="bundled"); in futuro un feed curato aggiungerà quelli a
// pagamento, già distinti dal campo price.

import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { ArrowRight, Boxes, Search, Store } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Card, CardContent, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useApiMutation, useCatalog } from "@/hooks/api";
import { useT } from "@/lib/i18n";
import * as ep from "@/api/endpoints";
import type { CatalogEntry } from "@/api/types";

export default function Hub() {
  const t = useT();
  const nav = useNavigate();
  const q = useCatalog();
  const [query, setQuery] = useState("");

  const install = useApiMutation(ep.installFromCatalog, {
    invalidate: ["workflows"],
    success: (wf) => t("hub.installed", { name: wf.name }),
  });

  const entries = useMemo(() => {
    const all = q.data ?? [];
    const s = query.trim().toLowerCase();
    if (!s) return all;
    return all.filter((e) =>
      [e.title, e.description, e.category ?? "", ...(e.tags ?? [])].join(" ").toLowerCase().includes(s),
    );
  }, [q.data, query]);

  const use = (e: CatalogEntry) =>
    install.mutate(e.id, { onSuccess: (wf) => nav(`/workflows/${wf.id}`) });

  return (
    <>
      <PageHeader title={t("hub.title")} description={t("hub.subtitle")} />

      <div className="mb-4 flex items-center gap-2">
        <div className="relative w-full max-w-sm">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="pl-8"
            placeholder={t("hub.search")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <p className="mb-6 text-xs text-muted-foreground">{t("hub.feedNote")}</p>

      {q.isLoading ? (
        <RowsSkeleton rows={4} />
      ) : q.isError ? (
        <ErrorState error={new Error(t("hub.error"))} onRetry={() => void q.refetch()} />
      ) : entries.length === 0 ? (
        <EmptyState title={t("hub.empty")} icon={Store} />
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {entries.map((e) => {
            const busy = install.isPending && install.variables === e.id;
            const paid = e.price !== "free";
            return (
              <Card key={e.id} className="flex flex-col">
                <CardHeader>
                  <div className="flex items-start justify-between gap-2">
                    <CardTitle className="text-base">{e.title}</CardTitle>
                    <Badge variant={paid ? "default" : "secondary"}>{paid ? t("hub.paid") : t("hub.free")}</Badge>
                  </div>
                </CardHeader>
                <CardContent className="flex-1">
                  <p className="text-sm text-muted-foreground">{e.description}</p>
                  {e.tags && e.tags.length > 0 && (
                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {e.tags.map((tag) => (
                        <Badge key={tag} variant="outline" className="font-normal">
                          {tag}
                        </Badge>
                      ))}
                    </div>
                  )}
                </CardContent>
                <CardFooter className="justify-between">
                  <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                    <Boxes className="size-3.5" />
                    {t("hub.nodes", { n: e.node_count })}
                  </span>
                  <Button size="sm" disabled={busy || paid} onClick={() => use(e)}>
                    {busy ? t("hub.installing") : t("hub.use")}
                    {!busy && <ArrowRight className="size-4" />}
                  </Button>
                </CardFooter>
              </Card>
            );
          })}
        </div>
      )}
    </>
  );
}

// Elenco dei finding con filtri (nell'URL, così un link conserva la vista),
// paginazione, export (report PDF/HTML e CSV), report pianificati via email
// (ReportScheduleDialog) e dettaglio in un pannello
// laterale. Di default i finding sono raggruppati per host (la macchina
// dell'asset): la paginazione è allora sugli host, e ogni gruppo carica i
// suoi finding quando è aperto. L'intestazione di un host mostra proprietario,
// tag e criticità (pagina Asset); tag e proprietario sono anche filtri.
//
// Triage: la vista predefinita è «Attivi» (triage=active, senza rischi
// accettati e falsi positivi), come i contatori della dashboard. Chi può
// scrivere seleziona i finding e usa la barra delle azioni in blocco; il
// dettaglio ha il triage del singolo finding, i commenti e la storia.

import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { BulkTriageBar, useMe } from "@/components/FindingTriage";
import { useAssets, useFindingHosts, useFindings, usePermissions, useWorkflows } from "@/hooks/api";
import type { FindingFilters } from "@/api/types";
import { isSeverity } from "@/lib/severity";
import { NO_VALUE, assetFacets, isCriticality } from "@/lib/assets";
import { triageFilterFromParam } from "@/lib/triage";
import { useT } from "@/lib/i18n";
import { ALL, HOST_PAGE_SIZE, OPEN_GROUPS_UP_TO, PAGE_SIZE } from "./findings/constants";
import { type Selection } from "./findings/selection";
import { ExportMenu } from "./findings/export-menu";
import { FindingsToolbar } from "./findings/findings-toolbar";
import { FindingsResults } from "./findings/findings-results";
import { FindingSheet } from "./findings/finding-sheet";

export default function Findings() {
  const t = useT();
  const [sp, setSp] = useSearchParams();
  const wfs = useWorkflows();
  // Le voci dei filtri per tag e proprietario: quelle dei metadati salvati.
  const assets = useAssets();
  const facets = useMemo(() => assetFacets(assets.data ?? []), [assets.data]);

  const filters: FindingFilters = useMemo(() => {
    const status = sp.get("status");
    const sev = sp.get("severity");
    const crit = sp.get("criticality");
    return {
      status: status === "resolved" || status === "all" ? status : "open",
      severity: isSeverity(sev) ? sev : "",
      asset: sp.get("asset") ?? "",
      host: sp.get("host") ?? "",
      kind: sp.get("kind") ?? "",
      workflow_id: sp.get("workflow_id") ? Number(sp.get("workflow_id")) : "",
      run_id: Number(sp.get("run_id")) > 0 ? Number(sp.get("run_id")) : "",
      search: sp.get("search") ?? "",
      overdue: sp.get("overdue") === "1",
      tag: sp.get("tag") ?? "",
      owner: sp.get("owner") ?? "",
      criticality: isCriticality(crit) || crit === NO_VALUE ? crit : "",
      triage: triageFilterFromParam(sp.get("triage")),
      assignee: sp.get("assignee") ?? "",
      expires_within: Number(sp.get("expires_within")) > 0 ? Number(sp.get("expires_within")) : "",
      page: Math.max(1, Number(sp.get("page") ?? 1) || 1),
      size: PAGE_SIZE,
    };
  }, [sp]);
  const me = useMe();
  const { write } = usePermissions();

  // Selezione per le azioni in blocco: si azzera quando cambiano i filtri o
  // la pagina (non quando si apre un dettaglio).
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const filtersKey = JSON.stringify(filters);
  useEffect(() => setSelected(new Set()), [filtersKey]);
  const sel: Selection | null = write
    ? {
        has: (id) => selected.has(id),
        set: (ids, on) =>
          setSelected((prev) => {
            const next = new Set(prev);
            for (const id of ids) {
              if (on) next.add(id);
              else next.delete(id);
            }
            return next;
          }),
      }
    : null;

  const update = (patch: Record<string, string | number | undefined>) => {
    const next = new URLSearchParams(sp);
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined || v === "" || v === ALL) next.delete(k);
      else next.set(k, String(v));
    }
    // Cambiando un filtro si torna alla prima pagina.
    if (!("page" in patch)) next.delete("page");
    setSp(next, { replace: true });
  };

  // Ricerca e asset si applicano dopo una breve pausa nella digitazione.
  const [search, setSearch] = useState(filters.search ?? "");
  const [asset, setAsset] = useState(filters.asset ?? "");
  useEffect(() => setSearch(filters.search ?? ""), [filters.search]);
  useEffect(() => setAsset(filters.asset ?? ""), [filters.asset]);
  useEffect(() => {
    const t = setTimeout(() => {
      if (search !== (filters.search ?? "") || asset !== (filters.asset ?? "")) update({ search, asset });
    }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search, asset]);

  // Raggruppamento per host: attivo salvo group=off nell'URL.
  const grouped = sp.get("group") !== "off";
  const q = useFindings(filters, !grouped);
  const hq = useFindingHosts({ ...filters, size: HOST_PAGE_SIZE }, grouped);
  const total = grouped ? (hq.data?.total ?? 0) : (q.data?.total ?? 0);
  const pages = Math.max(1, Math.ceil(total / (grouped ? HOST_PAGE_SIZE : PAGE_SIZE)));
  const openId = sp.get("id") ? Number(sp.get("id")) : null;
  // Gruppi aperti o chiusi a mano; gli altri seguono il default.
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  const groupsOpenByDefault = !!filters.host || (hq.data?.total ?? 0) <= OPEN_GROUPS_UP_TO;
  const openFinding = (id: number) => update({ id, page: filters.page });

  const hasFilters = !!(
    filters.severity ||
    filters.asset ||
    filters.host ||
    filters.kind ||
    filters.workflow_id ||
    filters.run_id ||
    filters.search ||
    filters.tag ||
    filters.owner ||
    filters.criticality ||
    filters.overdue ||
    filters.assignee ||
    filters.expires_within ||
    filters.triage !== "active" ||
    filters.status !== "open"
  );

  return (
    <>
      <PageHeader title={t("nav.findings")} description={t("fnd.subtitle")} actions={<ExportMenu filters={filters} />} />

      <Card className="gap-0 p-0">
        <FindingsToolbar
          filters={filters}
          update={update}
          search={search}
          setSearch={setSearch}
          asset={asset}
          setAsset={setAsset}
          workflows={wfs.data ?? []}
          facets={facets}
          me={me}
          grouped={grouped}
          triageAll={sp.get("triage") === "all"}
          hasFilters={hasFilters}
          onReset={() => setSp(new URLSearchParams(grouped ? {} : { group: "off" }), { replace: true })}
        />

        {sel && selected.size > 0 && <BulkTriageBar ids={[...selected]} onClear={() => setSelected(new Set())} />}

        <FindingsResults
          grouped={grouped}
          q={q}
          hq={hq}
          sel={sel}
          filters={filters}
          hasFilters={hasFilters}
          toggled={toggled}
          setToggled={setToggled}
          groupsOpenByDefault={groupsOpenByDefault}
          openFinding={openFinding}
          update={update}
        />

        <div className="flex items-center justify-between gap-2 border-t px-4 py-2 text-xs text-muted-foreground">
          <span>
            {t("fnd.pageInfo", { total, unit: grouped ? t("fnd.unitHosts") : t("fnd.unitFindings"), page: filters.page ?? 1, pages })}
          </span>
          <div className="flex gap-1">
            <Button variant="outline" size="icon" className="size-8" disabled={(filters.page ?? 1) <= 1} onClick={() => update({ page: (filters.page ?? 1) - 1 })} aria-label={t("fnd.prevPage")}>
              <ChevronLeft />
            </Button>
            <Button variant="outline" size="icon" className="size-8" disabled={(filters.page ?? 1) >= pages} onClick={() => update({ page: (filters.page ?? 1) + 1 })} aria-label={t("fnd.nextPage")}>
              <ChevronRight />
            </Button>
          </div>
        </div>
      </Card>

      <FindingSheet id={openId} onClose={() => update({ id: undefined, page: filters.page })} />
    </>
  );
}

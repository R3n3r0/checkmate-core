// Barra dei filtri della pagina Finding: ricerca, asset, stato, gravità, tipo,
// workflow, tag, proprietario, criticità host, triage, assegnatario, più gli
// interruttori «In ritardo» e «Raggruppa per host» e i chip dei filtri attivi.

import { Link } from "react-router";
import { Search, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import type { FindingFilters, WorkflowSummary } from "@/api/types";
import { SEVERITIES, SEVERITY_KEY } from "@/lib/severity";
import { NO_HOST, NO_HOST_LABEL } from "@/lib/hosts";
import { CRITICALITIES, CRITICALITY_KEY, NO_VALUE } from "@/lib/assets";
import { TRIAGE_FILTER_OPTIONS } from "@/lib/triage";
import { useT } from "@/lib/i18n";
import { ALL } from "./constants";

const KINDS = ["cve", "open-port", "tls-certificate", "http-header", "dns-mail", "ssh-algorithm", "breach-exposure", "sla-breach"];

interface FindingsToolbarProps {
  filters: FindingFilters;
  update: (patch: Record<string, string | number | undefined>) => void;
  search: string;
  setSearch: (v: string) => void;
  asset: string;
  setAsset: (v: string) => void;
  workflows: WorkflowSummary[];
  facets: { tags: string[]; owners: string[] };
  me: string | undefined;
  grouped: boolean;
  triageAll: boolean;
  hasFilters: boolean;
  onReset: () => void;
}

export function FindingsToolbar({ filters, update, search, setSearch, asset, setAsset, workflows, facets, me, grouped, triageAll, hasFilters, onReset }: FindingsToolbarProps) {
  const t = useT();
  return (
    <div className="flex flex-wrap items-center gap-2 border-b p-3">
      <div className="relative min-w-48 flex-1">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input className="pl-8" placeholder={t("fnd.searchPh")} value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      <Input className="w-40" placeholder={t("fnd.assetExactPh")} value={asset} onChange={(e) => setAsset(e.target.value)} />
      <Select value={filters.status} onValueChange={(v) => update({ status: v === "open" ? undefined : v })}>
        <SelectTrigger className="w-32">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="open">{t("fnd.statusOpen")}</SelectItem>
          <SelectItem value="resolved">{t("fnd.statusResolved")}</SelectItem>
          <SelectItem value="all">{t("fnd.statusAll")}</SelectItem>
        </SelectContent>
      </Select>
      <Select value={filters.severity || ALL} onValueChange={(v) => update({ severity: v })}>
        <SelectTrigger className="w-40">
          <SelectValue placeholder={t("fnd.minSeverityPh")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("fnd.anySeverity")}</SelectItem>
          {SEVERITIES.map((s) => (
            <SelectItem key={s} value={s}>
              {t("fnd.sevAtLeast", { label: t(SEVERITY_KEY[s]) })}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.kind || ALL} onValueChange={(v) => update({ kind: v })}>
        <SelectTrigger className="w-40">
          <SelectValue placeholder={t("fnd.typePh")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("fnd.anyType")}</SelectItem>
          {[...new Set([...KINDS, ...(filters.kind ? [filters.kind] : [])])].map((k) => (
            <SelectItem key={k} value={k}>
              {k}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.workflow_id ? String(filters.workflow_id) : ALL} onValueChange={(v) => update({ workflow_id: v })}>
        <SelectTrigger className="w-44">
          <SelectValue placeholder={t("fnd.workflowPh")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("fnd.anyWorkflow")}</SelectItem>
          {workflows.map((w) => (
            <SelectItem key={w.id} value={String(w.id)}>
              {w.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.tag || ALL} onValueChange={(v) => update({ tag: v })}>
        <SelectTrigger className="w-36" aria-label={t("fnd.tagHostAria")}>
          <SelectValue placeholder={t("fnd.tagPh")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("fnd.anyTag")}</SelectItem>
          {[...new Set([...facets.tags, ...(filters.tag ? [filters.tag] : [])])].map((t) => (
            <SelectItem key={t} value={t} className="font-mono">
              {t}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.owner || ALL} onValueChange={(v) => update({ owner: v })}>
        <SelectTrigger className="w-44" aria-label={t("fnd.ownerHostAria")}>
          <SelectValue placeholder={t("fnd.ownerPh")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("fnd.anyOwner")}</SelectItem>
          <SelectItem value={NO_VALUE}>{t("fnd.noOwner")}</SelectItem>
          {[...new Set([...facets.owners, ...(filters.owner && filters.owner !== NO_VALUE ? [filters.owner] : [])])].map((o) => (
            <SelectItem key={o} value={o}>
              {o}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.criticality || ALL} onValueChange={(v) => update({ criticality: v })}>
        <SelectTrigger className="w-40" aria-label={t("fnd.critHostAria")}>
          <SelectValue placeholder={t("fnd.critHostPh")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("fnd.anyCrit")}</SelectItem>
          {CRITICALITIES.map((c) => (
            <SelectItem key={c} value={c}>
              {t("fnd.hostAtLeast", { label: t(CRITICALITY_KEY[c]) })}
            </SelectItem>
          ))}
          <SelectItem value={NO_VALUE}>{t("fnd.critUnassigned")}</SelectItem>
        </SelectContent>
      </Select>
      <Select value={triageAll ? "all" : filters.triage || "active"} onValueChange={(v) => update({ triage: v === "active" ? undefined : v })}>
        <SelectTrigger className="w-48" aria-label={t("fnd.triageAria")}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {TRIAGE_FILTER_OPTIONS.map((o) => (
            <SelectItem key={o.value} value={o.value || "all"}>
              {t(o.key)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.assignee || ALL} onValueChange={(v) => update({ assignee: v })}>
        <SelectTrigger className="w-44" aria-label={t("fnd.assigneeAria")}>
          <SelectValue placeholder={t("fnd.assigneePh")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("fnd.anyAssignee")}</SelectItem>
          <SelectItem value={NO_VALUE}>{t("fnd.unassigned")}</SelectItem>
          {me && <SelectItem value={me}>{t("fnd.assignedToMe")}</SelectItem>}
          {filters.assignee && filters.assignee !== NO_VALUE && filters.assignee !== me && <SelectItem value={filters.assignee}>{filters.assignee}</SelectItem>}
        </SelectContent>
      </Select>
      {filters.host && (
        <Button variant="secondary" size="sm" className="font-mono" onClick={() => update({ host: undefined })} title={t("fnd.removeHostFilter")}>
          {t("fnd.hostFilter", { host: filters.host === NO_HOST ? NO_HOST_LABEL : filters.host })} <X />
        </Button>
      )}
      {!!filters.expires_within && (
        <Button variant="secondary" size="sm" onClick={() => update({ expires_within: undefined })} title={t("fnd.removeExpiryFilter")}>
          {t("fnd.expiringWithin", { n: filters.expires_within })} <X />
        </Button>
      )}
      <label className="flex cursor-pointer items-center gap-2 px-1 text-sm text-muted-foreground" title={t("fnd.overdueTip")}>
        <Switch checked={!!filters.overdue} onCheckedChange={(on) => update({ overdue: on ? 1 : undefined })} />
        {t("fnd.overdue")}
      </label>
      <label className="flex cursor-pointer items-center gap-2 px-1 text-sm text-muted-foreground">
        <Switch checked={grouped} onCheckedChange={(on) => update({ group: on ? undefined : "off" })} />
        {t("fnd.groupByHost")}
      </label>
      {filters.run_id ? (
        <span className="inline-flex items-center gap-1 rounded-md border bg-muted/40 py-0.5 pr-0.5 pl-2 text-sm">
          <Link to={`/runs/${filters.run_id}`} className="hover:underline">
            {t("fnd.onlyRun", { id: filters.run_id })}
          </Link>
          <Button variant="ghost" size="icon" className="size-6" aria-label={t("fnd.removeRunFilter")} onClick={() => update({ run_id: undefined })}>
            <X />
          </Button>
        </span>
      ) : null}
      {hasFilters && (
        <Button variant="ghost" size="sm" onClick={onReset}>
          <X /> {t("fnd.reset")}
        </Button>
      )}
    </div>
  );
}

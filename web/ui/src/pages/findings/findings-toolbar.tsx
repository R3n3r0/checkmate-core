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
import { SEVERITIES, SEVERITY_LABEL } from "@/lib/severity";
import { NO_HOST, NO_HOST_LABEL } from "@/lib/hosts";
import { CRITICALITIES, CRITICALITY_LABEL, NO_VALUE } from "@/lib/assets";
import { TRIAGE_FILTERS } from "@/lib/triage";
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
  return (
    <div className="flex flex-wrap items-center gap-2 border-b p-3">
      <div className="relative min-w-48 flex-1">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input className="pl-8" placeholder="Cerca titolo, chiave…" value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      <Input className="w-40" placeholder="Asset (esatto)" value={asset} onChange={(e) => setAsset(e.target.value)} />
      <Select value={filters.status} onValueChange={(v) => update({ status: v === "open" ? undefined : v })}>
        <SelectTrigger className="w-32">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="open">Aperti</SelectItem>
          <SelectItem value="resolved">Risolti</SelectItem>
          <SelectItem value="all">Tutti</SelectItem>
        </SelectContent>
      </Select>
      <Select value={filters.severity || ALL} onValueChange={(v) => update({ severity: v })}>
        <SelectTrigger className="w-40">
          <SelectValue placeholder="Gravità minima" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni gravità</SelectItem>
          {SEVERITIES.map((s) => (
            <SelectItem key={s} value={s}>
              ≥ {SEVERITY_LABEL[s]}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.kind || ALL} onValueChange={(v) => update({ kind: v })}>
        <SelectTrigger className="w-40">
          <SelectValue placeholder="Tipo" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni tipo</SelectItem>
          {[...new Set([...KINDS, ...(filters.kind ? [filters.kind] : [])])].map((k) => (
            <SelectItem key={k} value={k}>
              {k}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.workflow_id ? String(filters.workflow_id) : ALL} onValueChange={(v) => update({ workflow_id: v })}>
        <SelectTrigger className="w-44">
          <SelectValue placeholder="Workflow" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni workflow</SelectItem>
          {workflows.map((w) => (
            <SelectItem key={w.id} value={String(w.id)}>
              {w.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.tag || ALL} onValueChange={(v) => update({ tag: v })}>
        <SelectTrigger className="w-36" aria-label="Tag dell'host">
          <SelectValue placeholder="Tag" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni tag</SelectItem>
          {[...new Set([...facets.tags, ...(filters.tag ? [filters.tag] : [])])].map((t) => (
            <SelectItem key={t} value={t} className="font-mono">
              {t}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.owner || ALL} onValueChange={(v) => update({ owner: v })}>
        <SelectTrigger className="w-44" aria-label="Proprietario dell'host">
          <SelectValue placeholder="Proprietario" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni proprietario</SelectItem>
          <SelectItem value={NO_VALUE}>Senza proprietario</SelectItem>
          {[...new Set([...facets.owners, ...(filters.owner && filters.owner !== NO_VALUE ? [filters.owner] : [])])].map((o) => (
            <SelectItem key={o} value={o}>
              {o}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.criticality || ALL} onValueChange={(v) => update({ criticality: v })}>
        <SelectTrigger className="w-40" aria-label="Criticità minima dell'host">
          <SelectValue placeholder="Criticità host" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni criticità</SelectItem>
          {CRITICALITIES.map((c) => (
            <SelectItem key={c} value={c}>
              Host ≥ {CRITICALITY_LABEL[c]}
            </SelectItem>
          ))}
          <SelectItem value={NO_VALUE}>Criticità non assegnata</SelectItem>
        </SelectContent>
      </Select>
      <Select value={triageAll ? "all" : filters.triage || "active"} onValueChange={(v) => update({ triage: v === "active" ? undefined : v })}>
        <SelectTrigger className="w-48" aria-label="Triage">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {TRIAGE_FILTERS.map((o) => (
            <SelectItem key={o.value} value={o.value || "all"}>
              {o.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filters.assignee || ALL} onValueChange={(v) => update({ assignee: v })}>
        <SelectTrigger className="w-44" aria-label="Assegnatario">
          <SelectValue placeholder="Assegnatario" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni assegnatario</SelectItem>
          <SelectItem value={NO_VALUE}>Non assegnati</SelectItem>
          {me && <SelectItem value={me}>Assegnati a me</SelectItem>}
          {filters.assignee && filters.assignee !== NO_VALUE && filters.assignee !== me && <SelectItem value={filters.assignee}>{filters.assignee}</SelectItem>}
        </SelectContent>
      </Select>
      {filters.host && (
        <Button variant="secondary" size="sm" className="font-mono" onClick={() => update({ host: undefined })} title="Togli il filtro sull'host">
          Host: {filters.host === NO_HOST ? NO_HOST_LABEL : filters.host} <X />
        </Button>
      )}
      {!!filters.expires_within && (
        <Button variant="secondary" size="sm" onClick={() => update({ expires_within: undefined })} title="Togli il filtro sulla scadenza">
          Accettati in scadenza entro {filters.expires_within} g <X />
        </Button>
      )}
      <label className="flex cursor-pointer items-center gap-2 px-1 text-sm text-muted-foreground" title="Solo i finding aperti oltre la scadenza SLA (Impostazioni → Scadenze SLA)">
        <Switch checked={!!filters.overdue} onCheckedChange={(on) => update({ overdue: on ? 1 : undefined })} />
        In ritardo
      </label>
      <label className="flex cursor-pointer items-center gap-2 px-1 text-sm text-muted-foreground">
        <Switch checked={grouped} onCheckedChange={(on) => update({ group: on ? undefined : "off" })} />
        Raggruppa per host
      </label>
      {filters.run_id ? (
        <span className="inline-flex items-center gap-1 rounded-md border bg-muted/40 py-0.5 pr-0.5 pl-2 text-sm">
          <Link to={`/runs/${filters.run_id}`} className="hover:underline">
            Solo l'esecuzione #{filters.run_id}
          </Link>
          <Button variant="ghost" size="icon" className="size-6" aria-label="Togli il filtro per esecuzione" onClick={() => update({ run_id: undefined })}>
            <X />
          </Button>
        </span>
      ) : null}
      {hasFilters && (
        <Button variant="ghost" size="sm" onClick={onReset}>
          <X /> Azzera
        </Button>
      )}
    </div>
  );
}

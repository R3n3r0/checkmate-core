import { Search, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { CRITICALITIES, CRITICALITY_LABEL, NO_VALUE } from "@/lib/assets";

const ALL = "__all__";

export interface AssetFilter {
  search: string;
  tag: string;
  owner: string;
  criticality: string;
  status: string;
}

export function FilterBar({
  filter,
  facets,
  discovered,
  hasFilters,
  onUpdate,
  onReset,
}: {
  filter: AssetFilter;
  facets: { tags: string[]; owners: string[] };
  discovered: number;
  hasFilters: boolean;
  onUpdate: (patch: Record<string, string | undefined>) => void;
  onReset: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2 border-b p-3">
      <div className="relative min-w-48 flex-1">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input className="pl-8" placeholder="Cerca host, proprietario, note…" value={filter.search} onChange={(e) => onUpdate({ search: e.target.value })} />
      </div>
      <Select value={filter.tag || ALL} onValueChange={(v) => onUpdate({ tag: v })}>
        <SelectTrigger className="w-36" aria-label="Tag">
          <SelectValue placeholder="Tag" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni tag</SelectItem>
          {[...new Set([...facets.tags, ...(filter.tag ? [filter.tag] : [])])].map((t) => (
            <SelectItem key={t} value={t} className="font-mono">
              {t}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filter.owner || ALL} onValueChange={(v) => onUpdate({ owner: v })}>
        <SelectTrigger className="w-44" aria-label="Proprietario">
          <SelectValue placeholder="Proprietario" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni proprietario</SelectItem>
          <SelectItem value={NO_VALUE}>Senza proprietario</SelectItem>
          {[...new Set([...facets.owners, ...(filter.owner && filter.owner !== NO_VALUE ? [filter.owner] : [])])].map((o) => (
            <SelectItem key={o} value={o}>
              {o}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filter.criticality || ALL} onValueChange={(v) => onUpdate({ criticality: v })}>
        <SelectTrigger className="w-40" aria-label="Criticità minima">
          <SelectValue placeholder="Criticità" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni criticità</SelectItem>
          {CRITICALITIES.map((c) => (
            <SelectItem key={c} value={c}>
              ≥ {CRITICALITY_LABEL[c]}
            </SelectItem>
          ))}
          <SelectItem value={NO_VALUE}>Non assegnata</SelectItem>
        </SelectContent>
      </Select>
      <Select value={filter.status || ALL} onValueChange={(v) => onUpdate({ status: v })}>
        <SelectTrigger className="w-40" aria-label="Stato">
          <SelectValue placeholder="Stato" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Ogni stato</SelectItem>
          <SelectItem value="discovered">Da confermare</SelectItem>
          <SelectItem value="confirmed">Confermati</SelectItem>
          <SelectItem value="excluded">Esclusi</SelectItem>
          <SelectItem value={NO_VALUE}>Fuori inventario</SelectItem>
        </SelectContent>
      </Select>
      {discovered > 0 && filter.status !== "discovered" && (
        <Button variant="outline" size="sm" className="border-sev-medium/40 text-sev-medium" onClick={() => onUpdate({ status: "discovered" })}>
          {discovered} da confermare
        </Button>
      )}
      {hasFilters && (
        <Button variant="ghost" size="sm" onClick={onReset}>
          <X /> Azzera
        </Button>
      )}
    </div>
  );
}

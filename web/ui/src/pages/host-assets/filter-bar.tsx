import { Search, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { CRITICALITIES, CRITICALITY_KEY, NO_VALUE } from "@/lib/assets";
import { useT } from "@/lib/i18n";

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
  const t = useT();
  return (
    <div className="flex flex-wrap items-center gap-2 border-b p-3">
      <div className="relative min-w-48 flex-1">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input className="pl-8" placeholder={t("ha.searchPh")} value={filter.search} onChange={(e) => onUpdate({ search: e.target.value })} />
      </div>
      <Select value={filter.tag || ALL} onValueChange={(v) => onUpdate({ tag: v })}>
        <SelectTrigger className="w-36" aria-label={t("ha.tag")}>
          <SelectValue placeholder={t("ha.tag")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("ha.anyTag")}</SelectItem>
          {[...new Set([...facets.tags, ...(filter.tag ? [filter.tag] : [])])].map((t) => (
            <SelectItem key={t} value={t} className="font-mono">
              {t}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filter.owner || ALL} onValueChange={(v) => onUpdate({ owner: v })}>
        <SelectTrigger className="w-44" aria-label={t("ha.owner")}>
          <SelectValue placeholder={t("ha.owner")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("ha.anyOwner")}</SelectItem>
          <SelectItem value={NO_VALUE}>{t("ha.noOwner")}</SelectItem>
          {[...new Set([...facets.owners, ...(filter.owner && filter.owner !== NO_VALUE ? [filter.owner] : [])])].map((o) => (
            <SelectItem key={o} value={o}>
              {o}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={filter.criticality || ALL} onValueChange={(v) => onUpdate({ criticality: v })}>
        <SelectTrigger className="w-40" aria-label={t("ha.crit")}>
          <SelectValue placeholder={t("ha.crit")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("ha.anyCrit")}</SelectItem>
          {CRITICALITIES.map((c) => (
            <SelectItem key={c} value={c}>
              {t("ha.critAtLeast", { label: t(CRITICALITY_KEY[c]) })}
            </SelectItem>
          ))}
          <SelectItem value={NO_VALUE}>{t("ha.critUnassigned")}</SelectItem>
        </SelectContent>
      </Select>
      <Select value={filter.status || ALL} onValueChange={(v) => onUpdate({ status: v })}>
        <SelectTrigger className="w-40" aria-label={t("ha.status")}>
          <SelectValue placeholder={t("ha.status")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>{t("ha.anyStatus")}</SelectItem>
          <SelectItem value="discovered">{t("ha.statusToConfirm")}</SelectItem>
          <SelectItem value="confirmed">{t("ha.statusConfirmed")}</SelectItem>
          <SelectItem value="excluded">{t("ha.statusExcluded")}</SelectItem>
          <SelectItem value={NO_VALUE}>{t("ha.statusOutside")}</SelectItem>
        </SelectContent>
      </Select>
      {discovered > 0 && filter.status !== "discovered" && (
        <Button variant="outline" size="sm" className="border-sev-medium/40 text-sev-medium" onClick={() => onUpdate({ status: "discovered" })}>
          {t("ha.toConfirmCount", { n: discovered })}
        </Button>
      )}
      {hasFilters && (
        <Button variant="ghost" size="sm" onClick={onReset}>
          <X /> {t("ha.reset")}
        </Button>
      )}
    </div>
  );
}

// Il blocco "sugli asset" del dialogo di run: lo switch tra bersaglio e
// asset, e i campi che scelgono su quali asset confermati girare.

import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { Criticality, WorkflowParam } from "@/api/types";
import { CRITICALITIES, CRITICALITY_KEY } from "@/lib/assets";
import { useT } from "@/lib/i18n";

const ANY = "__any__";

/** Lo switch tra "su un bersaglio" e "sugli asset". */
export function RunModeToggle({ mode, onChange }: { mode: "one" | "assets"; onChange: (m: "one" | "assets") => void }) {
  const t = useT();
  return (
    <div className="grid grid-cols-2 gap-1 rounded-md border p-1" role="radiogroup" aria-label={t("form.runWhere")}>
      {(
        [
          ["one", t("form.onTarget")],
          ["assets", t("form.onAssets")],
        ] as const
      ).map(([k, label]) => (
        <button
          key={k}
          type="button"
          role="radio"
          aria-checked={mode === k}
          onClick={() => onChange(k)}
          className={
            "rounded px-2 py-1 text-xs focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none " +
            (mode === k ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-accent")
          }
        >
          {label}
        </button>
      ))}
    </div>
  );
}

/** I campi che scelgono gli asset: parametro che riceve l'host, tag, criticità minima. */
export function AssetScopeFields({
  stringParams,
  assetParam,
  onAssetParam,
  tag,
  onTag,
  crit,
  onCrit,
  tagProblem,
}: {
  stringParams: WorkflowParam[];
  assetParam: string;
  onAssetParam: (v: string) => void;
  tag: string;
  onTag: (v: string) => void;
  crit: Criticality | "";
  onCrit: (v: Criticality | "") => void;
  tagProblem: string | null;
}) {
  const t = useT();
  return (
    <div className="space-y-2 rounded-md border p-3">
      <div className="grid grid-cols-2 gap-2">
        <Select value={assetParam} onValueChange={onAssetParam}>
          <SelectTrigger className="col-span-2 h-8 w-full" aria-label={t("form.hostParamAria")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {stringParams.map((d) => (
              <SelectItem key={d.name} value={d.name}>
                {t("form.hostIn", { name: d.name })}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input className="h-8 font-mono" placeholder={t("form.tagPh")} value={tag} aria-invalid={!!tagProblem} onChange={(e) => onTag(e.target.value)} aria-label={t("form.tagAria")} />
        <Select value={crit || ANY} onValueChange={(v) => onCrit(v === ANY ? "" : (v as Criticality))}>
          <SelectTrigger className="h-8 w-full" aria-label={t("form.minCritAria")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ANY}>{t("form.anyCrit")}</SelectItem>
            {CRITICALITIES.map((c) => (
              <SelectItem key={c} value={c}>
                {t("form.critAtLeast", { label: t(CRITICALITY_KEY[c]) })}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {tagProblem ? <p className="text-xs text-sev-critical">{tagProblem}</p> : <p className="text-xs text-muted-foreground">{t("form.onlyConfirmed")}</p>}
    </div>
  );
}

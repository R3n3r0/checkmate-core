// Intestazione del dettaglio plugin: ritorno indietro nella pila, categoria,
// nome, versione, runtime ed effetti dichiarati.

import { ArrowLeft } from "lucide-react";
import { SheetDescription, SheetTitle } from "@/components/ui/sheet";
import type { Plugin } from "@/api/types";
import { cn } from "@/lib/utils";
import { categoryInfo, categoryOf, pluginName } from "@/features/flow/catalog";
import { iconOf, RuntimeBadge } from "../PluginBadges";
import { useT } from "@/lib/i18n";

export function DetailHeader({ p, plugins, stack, onBack }: { p: Plugin; plugins: Plugin[]; stack: string[]; onBack: () => void }) {
  const t = useT();
  const m = p.manifest;
  const k = categoryOf(p);
  const Icon = iconOf(k);
  return (
    <div className="space-y-2 border-b p-4 pr-12">
      {stack.length > 1 && (
        <button type="button" onClick={onBack} className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-3" /> {pluginName(plugins.find((x) => x.id === stack[stack.length - 2]) ?? p)}
        </button>
      )}
      <div className={cn("flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider", categoryInfo(k).color)}>
        <Icon className="size-3.5" /> {t(categoryInfo(k).labelKey)}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <SheetTitle className="text-lg">{pluginName(p)}</SheetTitle>
        {m?.version && <span className="font-mono text-xs text-muted-foreground">v{m.version}</span>}
        <RuntimeBadge p={p} />
        {m?.collects && <span className="rounded border px-1 text-[10px] text-muted-foreground">{t("add.collects")}</span>}
        {m?.effects?.length ? (
          m.effects.map((e) => (
            <span key={e} className="rounded border px-1 font-mono text-[10px] text-muted-foreground" title={t("pl.effectDeclared")}>
              {e}
            </span>
          ))
        ) : (
          <span className="rounded border border-amber-500/40 px-1 text-[10px] text-amber-500" title={t("pl.effectsUndeclaredTip")}>
            {t("pl.effectsUndeclared")}
          </span>
        )}
      </div>
      <SheetDescription>{m?.description || t("pl.noDescription")}</SheetDescription>
      <div className="flex flex-wrap gap-x-3 font-mono text-[11px] text-muted-foreground">
        <span>{p.id}</span>
        {!!m?.requires?.length && <span className="font-sans">{t("add.requires", { list: m.requires.join(", ") })}</span>}
      </div>
    </div>
  );
}

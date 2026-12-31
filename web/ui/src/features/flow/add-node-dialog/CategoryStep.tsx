// Primo passo della finestra: le tipologie di plugin e la fila dei plugin
// usati di recente. Compare quando non c'è ricerca né collegamento di partenza.

import { ChevronRight, History } from "lucide-react";
import type { Plugin } from "@/api/types";
import { cn } from "@/lib/utils";
import { iconOf } from "@/features/plugins/PluginBadges";
import { categoryInfo, categoryOf, groupByCategory, pluginName } from "../catalog";
import { useT } from "@/lib/i18n";

export function CategoryStep({
  groups,
  recents,
  onCat,
  onRecent,
}: {
  groups: ReturnType<typeof groupByCategory>;
  recents: Plugin[];
  onCat: (key: string) => void;
  onRecent: (p: Plugin) => void;
}) {
  const t = useT();
  if (!groups.length) return <p className="p-2 text-sm text-muted-foreground">{t("add.noPlugins")}</p>;
  return (
    <div className="space-y-4">
      {recents.length > 0 && (
        <div className="space-y-1.5">
          <div className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
            <History className="size-3" /> {t("add.recent")}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {recents.map((p) => {
              const k = categoryOf(p);
              const Icon = iconOf(k);
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => onRecent(p)}
                  className="inline-flex items-center gap-1.5 rounded-full border bg-card px-2.5 py-1 text-xs transition-colors hover:border-primary/50 hover:bg-accent/40"
                  title={p.manifest?.description}
                >
                  <Icon className={cn("size-3.5", categoryInfo(k).color)} />
                  {pluginName(p)}
                </button>
              );
            })}
          </div>
        </div>
      )}
      <div className="grid gap-2 sm:grid-cols-2">
        {groups.map((g) => {
          const Icon = iconOf(g.key);
          return (
            <button
              key={g.key}
              type="button"
              onClick={() => onCat(g.key)}
              className="group flex items-start gap-3 rounded-lg border bg-card p-3 text-left transition-colors hover:border-primary/50 hover:bg-accent/40 focus-visible:border-primary focus-visible:outline-none"
            >
              <span className="rounded-md bg-muted p-2">
                <Icon className={cn("size-5", g.info.color)} />
              </span>
              <span className="min-w-0 flex-1">
                <span className="flex items-center gap-2">
                  <span className="text-sm font-medium">{t(g.info.labelKey)}</span>
                  <span className="rounded-full bg-muted px-1.5 text-[10px] text-muted-foreground">{g.plugins.length}</span>
                </span>
                <span className="mt-0.5 block text-xs text-muted-foreground">{t(g.info.blurbKey)}</span>
              </span>
              <ChevronRight className="mt-1 size-4 shrink-0 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
            </button>
          );
        })}
      </div>
    </div>
  );
}

// Scheda di un esempio d'uso: titolo, catena tipica di plugin e config
// applicabile con un pulsante.

import { ChevronRight, Wand2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { Plugin, PluginExample } from "@/api/types";
import { findByName, prettyJSON } from "../docs";
import { useT } from "@/lib/i18n";

export function ExampleCard({
  ex,
  plugins,
  onOpen,
  onUse,
  useLabel,
}: {
  ex: PluginExample;
  plugins: Plugin[];
  onOpen: (name: string) => void;
  onUse?: (config: Record<string, unknown>) => void;
  useLabel: string;
}) {
  const t = useT();
  const cfg = ex.config && typeof ex.config === "object" && !Array.isArray(ex.config) ? ex.config : null;
  return (
    <div className="space-y-2 rounded-md border bg-card p-3">
      <div className="text-sm font-medium">{ex.title}</div>
      {ex.description && <p className="text-xs text-muted-foreground">{ex.description}</p>}
      {!!ex.chain?.length && (
        <div className="flex flex-wrap items-center gap-1" aria-label={t("pld.chainAria")}>
          {ex.chain.map((name, i) => {
            const installed = !!findByName(plugins, name);
            return (
              <span key={i} className="flex items-center gap-1">
                {i > 0 && <ChevronRight className="size-3 text-muted-foreground" />}
                {installed ? (
                  <button type="button" onClick={() => onOpen(name)} className="rounded-full border bg-muted px-2 py-0.5 font-mono text-[10px] hover:border-primary/50">
                    {name}
                  </button>
                ) : (
                  <span className="rounded-full border border-dashed px-2 py-0.5 font-mono text-[10px] text-muted-foreground" title={t("pld.notInstalledTip")}>
                    {name}
                  </span>
                )}
              </span>
            );
          })}
        </div>
      )}
      {cfg && (
        <pre className="max-h-64 overflow-auto rounded-md border bg-muted/50 p-2 font-mono text-[11px] leading-relaxed">{prettyJSON(cfg)}</pre>
      )}
      {cfg && onUse && (
        <Button size="sm" variant="outline" onClick={() => onUse(cfg)}>
          <Wand2 /> {useLabel}
        </Button>
      )}
    </div>
  );
}

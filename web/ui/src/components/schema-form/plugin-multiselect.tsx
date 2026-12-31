// Scelta multipla fra i plugin installati (x-ui: plugin-multiselect). Un ID
// salvato che non è più installato resta in elenco, spuntato e segnalato,
// così lo si può togliere: il server rifiuterebbe la config.

import type { JSONSchemaProp } from "@/api/types";
import { Checkbox } from "@/components/ui/checkbox";
import { usePlugins } from "@/hooks/api";
import { pluginChoices, toggleItem } from "@/features/schema/schema";
import { useT } from "@/lib/i18n";

export function PluginMultiSelect({ id, value, p, onChange }: { id: string; value: unknown; p: JSONSchemaProp; onChange: (v: string[] | undefined) => void }) {
  const t = useT();
  const q = usePlugins();
  const selected = Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
  const choices = pluginChoices(q.data ?? [], p);
  const known = new Set(choices.map((c) => c.id));
  const stale = q.data ? selected.filter((s) => !known.has(s)) : [];
  const set = (pid: string, on: boolean) => {
    const next = toggleItem(selected, pid, on);
    onChange(next.length ? next : undefined);
  };
  return (
    <div id={id} role="group" className="max-h-60 space-y-0.5 overflow-y-auto rounded-md border p-1.5">
      {q.isLoading && <p className="px-1.5 py-1 text-xs text-muted-foreground">{t("form.loadingPlugins")}</p>}
      {!q.isLoading && !choices.length && <p className="px-1.5 py-1 text-xs text-muted-foreground">{t("form.noPluginsAllowed")}</p>}
      {choices.map((pl) => {
        const cid = `${id}-${pl.id}`;
        return (
          <label key={pl.id} htmlFor={cid} className="flex cursor-pointer items-start gap-2 rounded px-1.5 py-1 hover:bg-accent">
            <Checkbox id={cid} className="mt-0.5" checked={selected.includes(pl.id)} onCheckedChange={(c) => set(pl.id, c === true)} />
            <span className="min-w-0">
              <span className="font-mono text-xs">{pl.id}</span> <span className="text-[11px] text-muted-foreground">· {pl.manifest.category}</span>
              {pl.manifest.description && <span className="block truncate text-[11px] text-muted-foreground">{pl.manifest.description}</span>}
            </span>
          </label>
        );
      })}
      {stale.map((s) => {
        const cid = `${id}-stale-${s}`;
        return (
          <label key={s} htmlFor={cid} className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 hover:bg-accent">
            <Checkbox id={cid} checked onCheckedChange={() => set(s, false)} />
            <span className="font-mono text-xs">{s}</span>
            <span className="text-[11px] text-sev-medium">{t("form.pluginStale")}</span>
          </label>
        );
      })}
    </div>
  );
}

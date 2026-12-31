// Icone di tipologia e badge di runtime/fiducia, condivisi fra la finestra
// "Aggiungi nodo" e il dettaglio del plugin.

import type { ComponentType } from "react";
import { ArrowLeftRight, Bell, Bot, Boxes, Bug, Globe, HeartPulse, Puzzle, Radar, ShieldCheck, Shuffle } from "lucide-react";
import type { Plugin } from "@/api/types";
import { isBuiltin } from "@/features/flow/catalog";
import { useT } from "@/lib/i18n";

const CAT_ICON: Record<string, ComponentType<{ className?: string }>> = {
  scan: Radar,
  webappscan: Globe,
  healthcheck: HeartPulse,
  inventory: Boxes,
  diff: ArrowLeftRight,
  exploit: Bug,
  transform: Shuffle,
  llm: Bot,
  alert: Bell,
};
export const iconOf = (cat: string) => CAT_ICON[cat] ?? Puzzle;

export function RuntimeBadge({ p }: { p: Plugin }) {
  const t = useT();
  if (isBuiltin(p)) {
    return (
      <span className="inline-flex items-center gap-0.5 rounded border border-emerald-500/40 px-1 text-[10px] text-emerald-500" title={t("pl.builtinTip")}>
        <ShieldCheck className="size-2.5" /> {t("pl.builtin")}
      </span>
    );
  }
  return (
    <>
      <span className="rounded border px-1 font-mono text-[10px] text-muted-foreground" title={t("pl.runtimeTip")}>
        {p.runtime}
      </span>
      {p.signed ? (
        <span className="rounded border border-emerald-500/40 px-1 text-[10px] text-emerald-500">{t("pl.signed")}</span>
      ) : p.trust === "trusted" ? (
        <span className="rounded border px-1 text-[10px] text-muted-foreground">{t("pl.trusted")}</span>
      ) : p.trust === "untrusted" ? (
        <span className="rounded border px-1 text-[10px] text-muted-foreground">{t("pl.untrusted")}</span>
      ) : null}
      {p.manifest.netguard_proxy && (
        <span className="rounded border px-1 text-[10px] text-muted-foreground" title={t("pl.proxyNetguardTip")}>
          {t("pl.proxyNetguard")}
        </span>
      )}
      {p.manifest.raw_network && (
        <span
          className="rounded border px-1 text-[10px] text-muted-foreground"
          title={t("pl.rawNetworkTip")}
        >
          {t("pl.rawNetwork")}
        </span>
      )}
    </>
  );
}

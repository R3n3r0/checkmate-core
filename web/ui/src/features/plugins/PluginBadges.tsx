// Icone di tipologia e badge di runtime/fiducia, condivisi fra la finestra
// "Aggiungi nodo" e il dettaglio del plugin.

import type { ComponentType } from "react";
import { ArrowLeftRight, Bell, Bot, Boxes, Bug, Globe, HeartPulse, Puzzle, Radar, ShieldCheck, Shuffle } from "lucide-react";
import type { Plugin } from "@/api/types";
import { isBuiltin } from "@/features/flow/catalog";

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
  if (isBuiltin(p)) {
    return (
      <span className="inline-flex items-center gap-0.5 rounded border border-emerald-500/40 px-1 text-[10px] text-emerald-500" title="Compilato dentro il server">
        <ShieldCheck className="size-2.5" /> integrato
      </span>
    );
  }
  return (
    <>
      <span className="rounded border px-1 font-mono text-[10px] text-muted-foreground" title="Runtime del plugin">
        {p.runtime}
      </span>
      {p.signed ? (
        <span className="rounded border border-emerald-500/40 px-1 text-[10px] text-emerald-500">firmato</span>
      ) : p.trust === "trusted" ? (
        <span className="rounded border px-1 text-[10px] text-muted-foreground">fidato</span>
      ) : p.trust === "untrusted" ? (
        <span className="rounded border px-1 text-[10px] text-muted-foreground">non fidato</span>
      ) : null}
      {p.manifest.netguard_proxy && (
        <span className="rounded border px-1 text-[10px] text-muted-foreground" title="Il traffico degli strumenti esterni passa dal proxy netguard dell'host">
          proxy netguard
        </span>
      )}
      {p.manifest.raw_network && (
        <span
          className="rounded border px-1 text-[10px] text-muted-foreground"
          title="Fa rete anche fuori da netguard: con un team in applica parte solo se tutti i bersagli dichiarati sono negli ambiti"
        >
          rete fuori da netguard
        </span>
      )}
    </>
  );
}

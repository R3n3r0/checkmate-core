// Una riga della lista dei plugin: nome, runtime, descrizione espandibile,
// ingressi/uscite e il pulsante "Dettagli". Il clic sulla riga sceglie il plugin.

import { useEffect, useRef, useState } from "react";
import { Info } from "lucide-react";
import { cn } from "@/lib/utils";
import { iconOf, RuntimeBadge } from "@/features/plugins/PluginBadges";
import { categoryInfo, categoryOf, pluginName, type Candidate } from "../catalog";
import { useT } from "@/lib/i18n";

export function PluginItem({
  c,
  index,
  active,
  showCat,
  onHover,
  onChoose,
  onInfo,
}: {
  c: Candidate;
  index: number;
  active: boolean;
  showCat: boolean;
  onHover: () => void;
  onChoose: () => void;
  onInfo: () => void;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const p = c.plugin;
  const m = p.manifest;
  const k = categoryOf(p);
  const Icon = iconOf(k);
  const description = m?.description ?? "";
  // "mostra tutto" solo se il testo è davvero tagliato dalle due righe.
  const descRef = useRef<HTMLSpanElement>(null);
  const [long, setLong] = useState(false);
  useEffect(() => {
    const el = descRef.current;
    if (el && !open) setLong(el.scrollHeight > el.clientHeight + 1);
  }, [description, open]);
  return (
    <div
      id={`add-node-opt-${index}`}
      data-index={index}
      role="option"
      aria-selected={active}
      onMouseMove={active ? undefined : onHover}
      onClick={onChoose}
      className={cn("cursor-pointer rounded-md border bg-card px-3 py-2 transition-colors", active ? "border-primary/60 bg-accent/50" : "hover:bg-accent/30")}
    >
      <div className="flex flex-wrap items-center gap-1.5">
        {showCat && <Icon className={cn("size-3.5 shrink-0", categoryInfo(k).color)} />}
        <span className="text-sm font-medium">{pluginName(p)}</span>
        <RuntimeBadge p={p} />
        {m?.collects && <span className="rounded border px-1 text-[10px] text-muted-foreground">{t("add.collects")}</span>}
        <span className="ml-auto flex items-center gap-2">
          {showCat && <span className={cn("text-[10px] font-semibold uppercase tracking-wider", categoryInfo(k).color)}>{t(categoryInfo(k).labelKey)}</span>}
          <button
            type="button"
            className="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] text-muted-foreground hover:bg-accent hover:text-foreground"
            onClick={(e) => {
              e.stopPropagation();
              onInfo();
            }}
            aria-label={t("add.detailsAria", { name: pluginName(p) })}
            title={t("add.docsExamplesTip")}
          >
            <Info className="size-3" /> {t("add.details")}
          </button>
        </span>
      </div>
      {description && (
        <div className="mt-0.5 text-xs text-muted-foreground">
          <span ref={descRef} className={cn("block", !open && "line-clamp-2")}>
            {description}
          </span>
          {(long || open) && (
            <button
              type="button"
              className="text-primary hover:underline"
              onClick={(e) => {
                e.stopPropagation();
                setOpen((o) => !o);
              }}
            >
              {open ? t("add.reduce") : t("add.showAll")}
            </button>
          )}
        </div>
      )}
      <div className="mt-1.5 flex flex-wrap items-center gap-1 font-mono text-[10px] text-muted-foreground">
        {(m?.inputs ?? []).map((i) => (
          <span key={`i${i.name}`} className={cn("rounded bg-muted px-1", c.input?.name === i.name && "bg-primary/20 text-primary")} title={i.description}>
            {i.name}
            {i.required && <span className="text-sev-critical">*</span>}:{i.type}
          </span>
        ))}
        {!m?.inputs?.length && <span className="italic">{t("add.noInput")}</span>}
        <span aria-hidden>→</span>
        {(m?.outputs ?? []).map((o) => (
          <span key={`o${o.name}`} className="rounded bg-primary/10 px-1 text-primary" title={o.description}>
            {o.name}:{o.type}
          </span>
        ))}
        {!m?.outputs?.length && <span className="italic">{t("add.noOutput")}</span>}
      </div>
      <div className="mt-1 flex flex-wrap gap-x-3 text-[11px]">
        {!!m?.requires?.length && <span className="text-muted-foreground">{t("add.requires", { list: m.requires.join(", ") })}</span>}
        {c.input && <span className="text-primary">{t("add.connectsTo", { name: c.input.name })}</span>}
        <span className="font-mono text-[10px] text-muted-foreground/70">{p.id}</span>
      </div>
    </div>
  );
}

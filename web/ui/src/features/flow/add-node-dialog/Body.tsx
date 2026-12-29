// Corpo della finestra "Aggiungi nodo": intestazione con ricerca, lista dei
// plugin (o le tipologie) e il pannello di dettaglio. Si smonta alla chiusura.

import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type RefObject } from "react";
import { ArrowLeft, Search } from "lucide-react";
import { DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import type { Plugin, Port } from "@/api/types";
import { PluginDetail } from "@/features/plugins/PluginDetail";
import {
  compatiblePlugins,
  groupByCategory,
  loadRecent,
  resolveRecent,
  searchPlugins,
  searchScore,
  type Candidate,
} from "../catalog";
import { CategoryStep } from "./CategoryStep";
import { PluginItem } from "./PluginItem";
import type { ConnectFrom } from "./types";

export function Body({
  plugins,
  from,
  onPick,
  inputRef,
}: {
  plugins: Plugin[];
  from: ConnectFrom | null;
  onPick: (p: Plugin, input?: Port, config?: Record<string, unknown>) => void;
  inputRef: RefObject<HTMLInputElement | null>;
}) {
  const [cat, setCat] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const [recent] = useState(loadRecent);
  const [info, setInfo] = useState<Candidate | null>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const groups = useMemo(() => groupByCategory(plugins), [plugins]);
  const query = q.trim();

  // Cosa mostrare: i compatibili (da un collegamento), i risultati della
  // ricerca, i plugin di una tipologia, oppure nulla (si scelgono le tipologie).
  const items: Candidate[] | null = useMemo(() => {
    if (from) {
      const c = compatiblePlugins(plugins, from.port.type);
      if (!query) return c;
      return c
        .map((x) => ({ x, s: searchScore(x.plugin, query) }))
        .filter((y) => y.s > 0)
        .sort((a, b) => b.s - a.s)
        .map((y) => y.x);
    }
    if (query) return searchPlugins(plugins, query).map((plugin) => ({ plugin }));
    if (cat) return (groups.find((g) => g.key === cat)?.plugins ?? []).map((plugin) => ({ plugin }));
    return null;
  }, [from, plugins, query, cat, groups]);

  const recents = useMemo(() => resolveRecent(recent, plugins), [recent, plugins]);
  const showCat = !!from || !!query;
  const cur = Math.min(active, Math.max(0, (items?.length ?? 1) - 1));

  useEffect(() => {
    listRef.current?.querySelector(`[data-index="${cur}"]`)?.scrollIntoView({ block: "nearest" });
  }, [cur, items]);

  const choose = (c: Candidate) => onPick(c.plugin, c.input);

  const openCat = (k: string) => {
    setCat(k);
    setActive(0);
    inputRef.current?.focus();
  };
  const back = () => {
    setCat(null);
    setQ("");
    setActive(0);
    inputRef.current?.focus();
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (info || !items?.length) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const d = e.key === "ArrowDown" ? 1 : -1;
      setActive((cur + d + items.length) % items.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      choose(items[cur]);
    }
  };

  const group = cat ? groups.find((g) => g.key === cat) : undefined;
  const title = from ? "Collega a…" : group && !query ? group.info.label : "Aggiungi nodo";
  const desc = from ? (
    <>
      Plugin che possono ricevere <b className="text-foreground">{from.port.name}</b> <span className="font-mono">({from.port.type})</span> da {from.nodeName}: il nodo
      scelto viene aggiunto già collegato.
    </>
  ) : group && !query ? (
    group.info.blurb
  ) : (
    "Scegli la tipologia, poi il plugin. Lo configuri subito dopo nel pannello a destra."
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col" onKeyDown={onKeyDown}>
      <DialogHeader className="space-y-1 border-b p-4 pr-12 text-left">
        <div className="flex items-center gap-2">
          {cat && !from && !query && (
            <button type="button" onClick={back} className="-ml-1 rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-foreground" aria-label="Torna alle tipologie">
              <ArrowLeft className="size-4" />
            </button>
          )}
          <DialogTitle>{title}</DialogTitle>
        </div>
        <DialogDescription>{desc}</DialogDescription>
        <div className="relative pt-2">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 mt-1 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            ref={inputRef}
            className="pl-8"
            placeholder={from ? "Filtra i plugin compatibili…" : "Cerca fra tutti i plugin: nome, descrizione, ID…"}
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setActive(0);
            }}
            role="combobox"
            aria-expanded={!!items}
            aria-controls="add-node-list"
            aria-activedescendant={items?.length ? `add-node-opt-${cur}` : undefined}
          />
        </div>
      </DialogHeader>

      <div ref={listRef} className="min-h-0 flex-1 overflow-y-auto p-3">
        {items === null ? (
          <CategoryStep groups={groups} recents={recents} onCat={openCat} onRecent={(p) => onPick(p)} />
        ) : items.length === 0 ? (
          <p className="p-2 text-sm text-muted-foreground">
            {from
              ? `Nessun plugin accetta ${from.port.type}${query ? ` con "${query}"` : ""}. I nodi di elaborazione (extract, map-fields, filter, merge) accettano qualunque tipo.`
              : `Nessun plugin corrisponde a "${query}".`}
          </p>
        ) : (
          <div id="add-node-list" role="listbox" aria-label="Plugin" className="space-y-1.5">
            {items.map((c, i) => (
              <PluginItem
                key={c.plugin.id}
                index={i}
                c={c}
                active={i === cur}
                showCat={showCat}
                onHover={() => setActive(i)}
                onChoose={() => choose(c)}
                onInfo={() => setInfo(c)}
              />
            ))}
          </div>
        )}
      </div>

      {/* Dal dettaglio, "Usa questa configurazione" aggiunge il nodo con
          quella config (e, se aperto da un collegamento, già collegato). */}
      <PluginDetail
        pluginId={info?.plugin.id ?? null}
        plugins={plugins}
        onClose={() => setInfo(null)}
        onClosed={() => inputRef.current?.focus()}
        useLabel="Aggiungi con questa configurazione"
        onUseExample={(p, config) => {
          const input = p.id === info?.plugin.id ? info.input : undefined;
          setInfo(null);
          onPick(p, input, config);
        }}
      />

      <div className="hidden border-t px-4 py-2 text-[11px] text-muted-foreground sm:block">
        <kbd className="rounded border px-1">↑</kbd> <kbd className="rounded border px-1">↓</kbd> per scegliere · <kbd className="rounded border px-1">Invio</kbd> per aggiungere ·{" "}
        <kbd className="rounded border px-1">Esc</kbd> per chiudere
      </div>
    </div>
  );
}

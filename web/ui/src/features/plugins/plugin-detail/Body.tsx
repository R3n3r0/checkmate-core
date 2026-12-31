// Corpo del dettaglio plugin: pila di navigazione fra schede, intestazione,
// porte, esempi, tabella della config e scheda Markdown.

import { useState } from "react";
import { BookOpen } from "lucide-react";
import { SheetDescription, SheetTitle } from "@/components/ui/sheet";
import type { Plugin } from "@/api/types";
import { usePluginDocs } from "@/hooks/api";
import { findByName, schemaRows } from "../docs";
import { useT } from "@/lib/i18n";
import { DetailHeader } from "./DetailHeader";
import { Section } from "./Section";
import { PortList } from "./PortList";
import { ExampleCard } from "./ExampleCard";
import { ConfigTable } from "./ConfigTable";
import { DocsSection } from "./DocsSection";

export function Body({
  startId,
  plugins,
  onUseExample,
  useLabel,
}: {
  startId: string;
  plugins: Plugin[];
  onUseExample?: (p: Plugin, config: Record<string, unknown>) => void;
  useLabel?: string;
}) {
  const t = useT();
  const label = useLabel ?? t("pld.useConfig");
  // I link fra schede aprono un altro plugin qui dentro: si tiene la pila
  // per tornare indietro.
  const [stack, setStack] = useState<string[]>([startId]);
  const id = stack[stack.length - 1];
  const p = plugins.find((x) => x.id === id);
  const docs = usePluginDocs(id);
  const open = (name: string) => {
    const t = findByName(plugins, name);
    if (t && t.id !== id) setStack((s) => [...s, t.id]);
  };

  if (!p) {
    return (
      <div className="p-6 text-sm text-muted-foreground">
        <SheetTitle>{t("pld.notInstalledTitle")}</SheetTitle>
        <SheetDescription className="mt-1">{t("pld.notInstalledDesc", { id })}</SheetDescription>
      </div>
    );
  }
  const m = p.manifest;
  const rows = schemaRows(m?.config_schema);
  const examples = m?.examples ?? [];

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <DetailHeader p={p} plugins={plugins} stack={stack} onBack={() => setStack((s) => s.slice(0, -1))} />

      {/* key: aprendo un'altra scheda si riparte dall'alto. */}
      <div key={id} className="min-h-0 flex-1 space-y-6 overflow-y-auto p-4">
        <Section title={t("pld.ports")}>
          <div className="grid gap-3 sm:grid-cols-2">
            <PortList title={t("pld.receives")} ports={m?.inputs ?? []} />
            <PortList title={t("pld.produces")} ports={m?.outputs ?? []} out />
          </div>
        </Section>

        {examples.length > 0 && (
          <Section title={t("pld.examples", { n: examples.length })}>
            <div className="space-y-3">
              {examples.map((ex, i) => (
                <ExampleCard key={i} ex={ex} plugins={plugins} onOpen={open} onUse={onUseExample ? (cfg) => onUseExample(p, cfg) : undefined} useLabel={label} />
              ))}
            </div>
          </Section>
        )}

        <Section title={t("pld.config")}>
          <ConfigTable rows={rows} />
        </Section>

        <Section title={t("pld.docs")} icon={<BookOpen className="size-3.5" />}>
          <DocsSection docs={docs} onCard={open} />
        </Section>
      </div>
    </div>
  );
}

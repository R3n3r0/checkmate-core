// Scheda Markdown completa del plugin, caricata via API. react-markdown e
// remark-gfm pesano: si scaricano solo aprendo una scheda.

import { lazy, Suspense } from "react";
import { Loader2 } from "lucide-react";
import type { usePluginDocs } from "@/hooks/api";
import { errorText } from "@/lib/format";

const Markdown = lazy(() => import("../Markdown").then((m) => ({ default: m.Markdown })));

export function DocsSection({ docs, onCard }: { docs: ReturnType<typeof usePluginDocs>; onCard: (name: string) => void }) {
  if (docs.isLoading) {
    return (
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Loader2 className="size-3.5 animate-spin" /> Caricamento della scheda…
      </div>
    );
  }
  if (docs.error) {
    return <p className="text-xs text-sev-medium">Documentazione non disponibile: {errorText(docs.error)}</p>;
  }
  if (docs.data?.source === "none" || !docs.data?.markdown) {
    return <p className="text-xs text-muted-foreground">Questo plugin non ha ancora una scheda di documentazione.</p>;
  }
  return (
    <>
      {docs.data.source === "manifest" && <p className="mb-2 text-[11px] text-muted-foreground">Descrizione fornita dal plugin stesso.</p>}
      <Suspense fallback={<div className="text-xs text-muted-foreground">Caricamento…</div>}>
        <Markdown source={docs.data.markdown} onCard={onCard} />
      </Suspense>
    </>
  );
}

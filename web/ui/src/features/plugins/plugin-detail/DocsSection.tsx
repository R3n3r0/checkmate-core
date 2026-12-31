// Scheda Markdown completa del plugin, caricata via API. react-markdown e
// remark-gfm pesano: si scaricano solo aprendo una scheda.

import { lazy, Suspense } from "react";
import { Loader2 } from "lucide-react";
import type { usePluginDocs } from "@/hooks/api";
import { errorText } from "@/lib/format";
import { useT } from "@/lib/i18n";

const Markdown = lazy(() => import("../Markdown").then((m) => ({ default: m.Markdown })));

export function DocsSection({ docs, onCard }: { docs: ReturnType<typeof usePluginDocs>; onCard: (name: string) => void }) {
  const t = useT();
  if (docs.isLoading) {
    return (
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Loader2 className="size-3.5 animate-spin" /> {t("pld.loadingDoc")}
      </div>
    );
  }
  if (docs.error) {
    return <p className="text-xs text-sev-medium">{t("pld.docUnavailable", { err: errorText(docs.error) })}</p>;
  }
  if (docs.data?.source === "none" || !docs.data?.markdown) {
    return <p className="text-xs text-muted-foreground">{t("pld.noDocCard")}</p>;
  }
  return (
    <>
      {docs.data.source === "manifest" && <p className="mb-2 text-[11px] text-muted-foreground">{t("pld.descFromPlugin")}</p>}
      <Suspense fallback={<div className="text-xs text-muted-foreground">{t("common.loading")}</div>}>
        <Markdown source={docs.data.markdown} onCard={onCard} />
      </Suspense>
    </>
  );
}

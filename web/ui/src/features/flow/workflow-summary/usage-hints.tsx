// Pannello collassabile "Come si usa" in fondo al riepilogo workflow: suggerimenti d'uso dell'editor.

import { ChevronRight } from "lucide-react";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { useT } from "@/lib/i18n";

export function UsageHints() {
  const t = useT();
  return (
    <Collapsible className="rounded-md border">
      <CollapsibleTrigger className="group flex w-full items-center gap-1.5 px-2 py-1.5 text-left font-medium hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none">
        <ChevronRight className="size-3.5 text-muted-foreground transition-transform group-data-[state=open]:rotate-90" />
        {t("fs.howTo")}
      </CollapsibleTrigger>
      <CollapsibleContent>
        <ul className="list-disc space-y-1 px-2 pt-1 pb-2 pl-6 text-muted-foreground">
          <li>{t("fs.hint1")}</li>
          <li>
            {t("fs.hint2Pre")}<b>{t("fs.hint2Bold")}</b>{t("fs.hint2Mid")}<kbd className="rounded border px-1">A</kbd>{t("fs.hint2Post")}
          </li>
          <li>{t("fs.hint3Pre")}<code>any</code>{t("fs.hint3Post")}</li>
          <li>{t("fs.hint4")}</li>
          <li>
            <kbd className="rounded border px-1">Canc</kbd>{t("fs.hint5Mid")}<kbd className="rounded border px-1">⌫</kbd>{t("fs.hint5Post")}
          </li>
        </ul>
      </CollapsibleContent>
    </Collapsible>
  );
}

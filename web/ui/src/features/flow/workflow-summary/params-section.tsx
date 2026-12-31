// Sezione "Parametri" del riepilogo workflow: elenco dei parametri o invito a crearne.

import { SlidersHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { placeholder, valueText } from "@/lib/params";
import type { WorkflowParam } from "@/api/types";
import { Section } from "./section";
import { useT } from "@/lib/i18n";

export function ParamsSection({ params, readOnly, onEditParams }: { params: WorkflowParam[]; readOnly?: string; onEditParams: () => void }) {
  const t = useT();
  return (
    <Section
      title={t("fs.params")}
      action={
        <Button variant="ghost" size="sm" className="h-6 px-1.5 text-[11px]" onClick={onEditParams}>
          <SlidersHorizontal className="size-3" /> {readOnly ? t("fs.view") : t("common.edit")}
        </Button>
      }
    >
      {!params.length ? (
        <p className="text-muted-foreground">
          {t("fs.noParams")}
        </p>
      ) : (
        <ul className="space-y-1">
          {params.map((p) => (
            <li key={p.name} className="flex items-baseline gap-2">
              <code className="shrink-0">{placeholder(p.name)}</code>
              <span className="min-w-0 flex-1 truncate text-muted-foreground" title={p.description}>
                {p.title || (p.type === "list" ? t("fparams.typeList") : t("fparams.typeText"))}
                {p.required && t("fnode.required")}
                {p.target && t("fs.target")}
                {valueText(p.default) && t("fs.default", { val: valueText(p.default).replace(/\n/g, ",") })}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

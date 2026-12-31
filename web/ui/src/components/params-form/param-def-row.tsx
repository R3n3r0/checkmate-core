// Una riga dell'editor delle definizioni dei parametri, con le conversioni
// bozza↔definizione (il default come testo, come nei valori).

import { Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import type { WorkflowParam, WorkflowParamType } from "@/api/types";
import { placeholder, splitList, valueText } from "@/lib/params";
import { useT } from "@/lib/i18n";

/** Una definizione nel modulo: il default come testo, come nei valori. */
export interface DefDraft extends Omit<WorkflowParam, "default"> {
  default: string;
}

export const draftOf = (d: WorkflowParam): DefDraft => ({ ...d, default: valueText(d.default) });

export function defOf(d: DefDraft): WorkflowParam {
  const out: WorkflowParam = { name: d.name.trim(), type: d.type };
  if (d.title?.trim()) out.title = d.title.trim();
  if (d.description?.trim()) out.description = d.description.trim();
  if (d.required) out.required = true;
  if (d.target) out.target = true;
  if (d.type === "list") {
    const l = splitList(d.default);
    if (l.length) out.default = l;
  } else if (d.default.trim()) out.default = d.default.trim();
  return out;
}

/** Una riga del modulo delle definizioni. */
export function ParamDefRow({
  row,
  readOnly,
  onChange,
  onRemove,
}: {
  row: DefDraft;
  readOnly?: boolean;
  onChange: (patch: Partial<DefDraft>) => void;
  onRemove: () => void;
}) {
  const t = useT();
  const r = row;
  return (
    <div className="space-y-2 rounded-md border p-3">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1fr_8rem_auto]">
        <Input aria-label={t("form.pd.nameAria")} className="h-8 font-mono" placeholder={t("form.pd.namePh")} value={r.name} disabled={readOnly} onChange={(e) => onChange({ name: e.target.value })} />
        <Input aria-label={t("form.pd.titleAria")} className="h-8" placeholder={t("form.pd.titlePh")} value={r.title ?? ""} disabled={readOnly} onChange={(e) => onChange({ title: e.target.value })} />
        <Select value={r.type} disabled={readOnly} onValueChange={(v) => onChange({ type: v as WorkflowParamType })}>
          <SelectTrigger className="h-8 w-full" aria-label={t("form.pd.typeAria")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="string">{t("form.pd.typeText")}</SelectItem>
            <SelectItem value="list">{t("form.pd.typeList")}</SelectItem>
          </SelectContent>
        </Select>
        <Button variant="ghost" size="icon" className="size-8 text-muted-foreground hover:text-sev-critical" disabled={readOnly} onClick={onRemove} aria-label={t("form.pd.remove", { name: r.name })}>
          <Trash2 />
        </Button>
      </div>
      {r.type === "list" ? (
        <Textarea aria-label={t("form.pd.defaultAria")} className="min-h-12 font-mono text-sm" placeholder={t("form.pd.defaultListPh")} value={r.default} disabled={readOnly} onChange={(e) => onChange({ default: e.target.value })} />
      ) : (
        <Input aria-label={t("form.pd.defaultAria")} className="h-8 font-mono" placeholder={t("form.pd.defaultPh")} value={r.default} disabled={readOnly} onChange={(e) => onChange({ default: e.target.value })} />
      )}
      <Input aria-label={t("form.pd.descAria")} className="h-8" placeholder={t("form.pd.descPh")} value={r.description ?? ""} disabled={readOnly} onChange={(e) => onChange({ description: e.target.value })} />
      <div className="flex items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-4">
          <label className="flex items-center gap-2 text-xs">
            <Checkbox checked={!!r.required} disabled={readOnly} onCheckedChange={(c) => onChange({ required: c === true })} /> {t("form.pd.required")}
          </label>
          <label
            className="flex items-center gap-2 text-xs"
            title={t("form.pd.targetTip")}
          >
            <Checkbox checked={!!r.target} disabled={readOnly} onCheckedChange={(c) => onChange({ target: c === true })} /> {t("form.pd.target")}
          </label>
        </div>
        {/^[a-z][a-z0-9_]*$/.test(r.name.trim()) && <code className="text-[11px] text-muted-foreground">{placeholder(r.name.trim())}</code>}
      </div>
    </div>
  );
}

// Form di creazione di un trigger: espressione cron, valori dei parametri e
// selettore opzionale degli asset su cui eseguire a ogni scatto.

import { useState } from "react";
import { Plus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ParamFields } from "@/components/ParamsForm";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { Criticality, TriggerRequest, WorkflowParam } from "@/api/types";
import { readParamForm, valueText } from "@/lib/params";
import { CRITICALITIES, CRITICALITY_KEY, parseTags } from "@/lib/assets";
import { cronProblem } from "@/features/flow/cron";
import { tr, useT } from "@/lib/i18n";

const ANY = "__any__";

export function TriggerForm({ wfId, defs, write }: { wfId: number; defs: WorkflowParam[]; write: boolean }) {
  const t = useT();
  const [expr, setExpr] = useState("");
  const [form, setForm] = useState<Record<string, string>>({});
  // Selettore degli asset: param vuoto = trigger normale.
  const [assetParam, setAssetParam] = useState("");
  const [tag, setTag] = useState("");
  const [crit, setCrit] = useState<Criticality | "">("");
  const [touched, setTouched] = useState(false);
  const problem = expr.trim() ? cronProblem(expr) : null;
  const read = readParamForm(defs, form, { skip: assetParam ? [assetParam] : [], withDefaults: true });
  const tagProblem = tag.trim() && parseTags(tag).invalid.length ? t("wf.tagInvalid") : null;
  const bad = !!problem || Object.keys(read.errors).length > 0 || !!tagProblem;
  const stringParams = defs.filter((d) => d.type === "string");
  const add = useApiMutation((req: TriggerRequest) => ep.createTrigger(wfId, req), { invalidate: ["triggers"], success: tr("wf.triggerCreated") });
  const reset = () => {
    setExpr("");
    setForm({});
    setAssetParam("");
    setTag("");
    setCrit("");
    setTouched(false);
  };
  return (
    <form
      hidden={!write}
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        setTouched(true);
        if (bad || !expr.trim()) return;
        const req: TriggerRequest = { cron_expr: expr.trim() };
        if (Object.keys(read.values).length) req.params = read.values;
        if (assetParam) req.assets = { param: assetParam, ...(tag.trim() ? { tag: parseTags(tag).tags[0] } : {}), ...(crit ? { criticality: crit } : {}) };
        add.mutate(req, { onSuccess: reset });
      }}
    >
      <div className="space-y-1.5">
        <div className="flex gap-2">
          <Input className="font-mono" placeholder={t("wf.cronPh")} value={expr} aria-invalid={!!problem} onChange={(e) => setExpr(e.target.value)} />
          <Button type="submit" disabled={!expr.trim() || (touched && bad) || add.isPending}>
            <Plus /> {t("common.add")}
          </Button>
        </div>
        <p className={problem ? "text-xs text-sev-critical" : "text-xs text-muted-foreground"}>
          {problem ?? t("wf.cronHelp")}
        </p>
      </div>
      {defs.length > 0 && (
        <div className="space-y-3 rounded-md border p-3">
          <p className="text-xs font-medium">{t("wf.paramValues")}</p>
          <ParamFields
            defs={defs}
            form={form}
            skip={assetParam ? [assetParam] : []}
            errors={touched ? read.errors : undefined}
            onChange={(k, v) => setForm((f) => ({ ...f, [k]: v }))}
            hint={(d) => (valueText(d.default) && !form[d.name]?.trim() ? t("wf.hintDefault", { val: valueText(d.default).replace(/\n/g, ",") }) : undefined)}
          />
          {stringParams.length > 0 && (
            <div className="space-y-2 border-t pt-3">
              <p className="text-xs font-medium">{t("wf.runOnAssets")}</p>
              <p className="text-xs text-muted-foreground">
                {t("wf.runOnAssetsDesc")}
              </p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Select value={assetParam || ANY} onValueChange={(v) => setAssetParam(v === ANY ? "" : v)}>
                  <SelectTrigger className="h-8 w-full" aria-label={t("wf.hostParamAria")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={ANY}>{t("wf.noFixedValues")}</SelectItem>
                    {stringParams.map((d) => (
                      <SelectItem key={d.name} value={d.name}>
                        {t("form.hostIn", { name: d.name })}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Input className="h-8 font-mono" placeholder={t("form.tagPh")} disabled={!assetParam} value={tag} aria-invalid={!!tagProblem} onChange={(e) => setTag(e.target.value)} aria-label={t("form.tagAria")} />
                <Select value={crit || ANY} disabled={!assetParam} onValueChange={(v) => setCrit(v === ANY ? "" : (v as Criticality))}>
                  <SelectTrigger className="h-8 w-full" aria-label={t("form.minCritAria")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={ANY}>{t("form.anyCrit")}</SelectItem>
                    {CRITICALITIES.map((c) => (
                      <SelectItem key={c} value={c}>
                        {t("form.critAtLeast", { label: t(CRITICALITY_KEY[c]) })}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              {tagProblem && <p className="text-xs text-sev-critical">{tagProblem}</p>}
            </div>
          )}
        </div>
      )}
    </form>
  );
}

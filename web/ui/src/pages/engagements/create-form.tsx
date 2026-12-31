// Creazione di un ingaggio in bozza (§1/§6): perimetro, finestre, soglia di
// intrusività (numerica L0/L1, con leggenda) e riferimenti ai segreti (SOLO i
// nomi NOME@host, mai i valori).

import { useState } from "react";
import { Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { DialogFooter } from "@/components/ui/dialog";
import { TeamField } from "@/components/TeamField";
import { IntrusivityLegend } from "@/components/IntrusivityLegend";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { Engagement } from "@/api/types";
import { WINDOW_HELP, MAX_TARGETS, parseTargets, splitWindows, windowError } from "@/lib/policy";
import {
  EMPTY_ENGAGEMENT_FORM,
  LIVELLI,
  SECRET_REF_HELP,
  engagementFormError,
  parseSecretRefs,
  requestFromEngagementForm,
  type EngagementForm,
} from "@/lib/engagements";
import { ElencoInput, type RigaErrore } from "@/pages/engagements/list-input";
import { cn } from "@/lib/utils";
import { tr, useT } from "@/lib/i18n";

export function CreateForm({ onCreated }: { onCreated: (e: Engagement) => void }) {
  const t = useT();
  const [f, setF] = useState<EngagementForm>(EMPTY_ENGAGEMENT_FORM);
  const set = (patch: Partial<EngagementForm>) => setF((cur) => ({ ...cur, ...patch }));
  const err = engagementFormError(f);
  const pt = parseTargets(f.targets);
  const wins = splitWindows(f.finestre);
  const winErr: RigaErrore[] = wins.map((w, i) => ({ line: i + 1, error: windowError(w) ?? "" })).filter((e) => e.error);
  const ps = parseSecretRefs(f.riferimentiSegreti);
  const crea = useApiMutation((req: ReturnType<typeof requestFromEngagementForm>) => ep.createEngagement(req), {
    invalidate: ["engagements"],
    success: (e) => tr("eng.createdToast", { name: e.nome }),
  });

  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) crea.mutate(requestFromEngagementForm(f), { onSuccess: onCreated });
      }}
    >
      <div className="grid gap-2 sm:grid-cols-[2fr_1fr]">
        <div className="space-y-1">
          <Label htmlFor="eng-nome">{t("eng.nome")}</Label>
          <Input id="eng-nome" value={f.nome} onChange={(e) => set({ nome: e.target.value })} placeholder={t("eng.nomePh")} required maxLength={100} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="eng-team">{t("eng.team")}</Label>
          <TeamField value={f.team} onChange={(team) => set({ team })} className="w-full" />
        </div>
      </div>
      <div className="space-y-1">
        <Label htmlFor="eng-desc">{t("eng.descrizione")}</Label>
        <Input id="eng-desc" value={f.descrizione} onChange={(e) => set({ descrizione: e.target.value })} placeholder={t("eng.descPh")} maxLength={500} />
      </div>
      <fieldset className="space-y-1.5">
        <legend className="text-sm font-medium">{t("eng.levelLegend")}</legend>
        <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label={t("eng.levelLegend")}>
          {LIVELLI.map((l) => (
            <button
              key={l.value}
              type="button"
              role="radio"
              aria-checked={f.livello === l.value}
              onClick={() => set({ livello: l.value })}
              title={t(l.helpKey)}
              className={cn("rounded-md border px-2 py-0.5 text-xs", f.livello === l.value ? "border-primary bg-primary/10" : "text-muted-foreground hover:bg-accent")}
            >
              <span className="font-mono">L{l.n}</span> · {t(l.labelKey)}
            </button>
          ))}
        </div>
        <IntrusivityLegend soglia={f.livello} className="rounded-md border bg-muted/30 p-2" />
      </fieldset>
      <ElencoInput
        id="eng-targets"
        label={t("eng.perimeterLabel")}
        value={f.targets}
        onChange={(targets) => set({ targets })}
        placeholder={"app.esempio.it\n*.api.esempio.it\n10.20.0.0/16\n203.0.113.7"}
        items={pt.targets}
        errors={pt.errors}
        help={t("eng.perimeterHelp", { n: pt.targets.length, max: MAX_TARGETS })}
      />
      <ElencoInput
        id="eng-finestre"
        label={t("eng.windowsLabel")}
        value={f.finestre}
        onChange={(finestre) => set({ finestre })}
        placeholder={"lun-ven 20:00-23:00 Europe/Rome\nsab,dom 00:00-24:00 Europe/Rome"}
        items={wins.filter((w) => !windowError(w))}
        errors={winErr}
        minClass="max-h-40 min-h-16"
        help={t(WINDOW_HELP)}
      />
      <ElencoInput
        id="eng-segreti"
        label={t("eng.secretsLabel")}
        value={f.riferimentiSegreti}
        onChange={(riferimentiSegreti) => set({ riferimentiSegreti })}
        placeholder={"PORTALE_USER@app.esempio.it\nPORTALE_PASS@app.esempio.it"}
        items={ps.refs}
        errors={ps.errors}
        minClass="max-h-40 min-h-16"
        help={t(SECRET_REF_HELP)}
      />
      <DialogFooter>
        {err && <span className="mr-auto self-center text-xs text-muted-foreground">{err}</span>}
        <Button type="submit" size="sm" disabled={crea.isPending || !!err}>
          {crea.isPending ? <Loader2 className="animate-spin" /> : null} {t("eng.createDraft")}
        </Button>
      </DialogFooter>
    </form>
  );
}

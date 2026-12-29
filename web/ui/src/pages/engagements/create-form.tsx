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

export function CreateForm({ onCreated }: { onCreated: (e: Engagement) => void }) {
  const [f, setF] = useState<EngagementForm>(EMPTY_ENGAGEMENT_FORM);
  const set = (patch: Partial<EngagementForm>) => setF((cur) => ({ ...cur, ...patch }));
  const err = engagementFormError(f);
  const pt = parseTargets(f.targets);
  const wins = splitWindows(f.finestre);
  const winErr: RigaErrore[] = wins.map((w, i) => ({ line: i + 1, error: windowError(w) ?? "" })).filter((e) => e.error);
  const ps = parseSecretRefs(f.riferimentiSegreti);
  const crea = useApiMutation((req: ReturnType<typeof requestFromEngagementForm>) => ep.createEngagement(req), {
    invalidate: ["engagements"],
    success: (e) => `Ingaggio «${e.nome}» creato in bozza: va approvato da un'altra persona`,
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
          <Label htmlFor="eng-nome">Nome</Label>
          <Input id="eng-nome" value={f.nome} onChange={(e) => set({ nome: e.target.value })} placeholder="es. esposizione portale clienti" required maxLength={100} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="eng-team">Team</Label>
          <TeamField value={f.team} onChange={(team) => set({ team })} className="w-full" />
        </div>
      </div>
      <div className="space-y-1">
        <Label htmlFor="eng-desc">Descrizione</Label>
        <Input id="eng-desc" value={f.descrizione} onChange={(e) => set({ descrizione: e.target.value })} placeholder="chi ha autorizzato, fino a quando" maxLength={500} />
      </div>
      <fieldset className="space-y-1.5">
        <legend className="text-sm font-medium">Livello di intrusività</legend>
        <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Livello di intrusività">
          {LIVELLI.map((l) => (
            <button
              key={l.value}
              type="button"
              role="radio"
              aria-checked={f.livello === l.value}
              onClick={() => set({ livello: l.value })}
              title={l.help}
              className={cn("rounded-md border px-2 py-0.5 text-xs", f.livello === l.value ? "border-primary bg-primary/10" : "text-muted-foreground hover:bg-accent")}
            >
              <span className="font-mono">L{l.n}</span> · {l.label}
            </button>
          ))}
        </div>
        <IntrusivityLegend soglia={f.livello} className="rounded-md border bg-muted/30 p-2" />
      </fieldset>
      <ElencoInput
        id="eng-targets"
        label="Perimetro: bersagli, uno per riga"
        value={f.targets}
        onChange={(targets) => set({ targets })}
        placeholder={"app.esempio.it\n*.api.esempio.it\n10.20.0.0/16\n203.0.113.7"}
        items={pt.targets}
        errors={pt.errors}
        help={`${pt.targets.length} bersagli, al massimo ${MAX_TARGETS}. Host, domini (*.esempio.it), IP o reti (max /16). Niente «*».`}
      />
      <ElencoInput
        id="eng-finestre"
        label="Finestre temporali (vuoto: sempre)"
        value={f.finestre}
        onChange={(finestre) => set({ finestre })}
        placeholder={"lun-ven 20:00-23:00 Europe/Rome\nsab,dom 00:00-24:00 Europe/Rome"}
        items={wins.filter((w) => !windowError(w))}
        errors={winErr}
        minClass="max-h-40 min-h-16"
        help={WINDOW_HELP}
      />
      <ElencoInput
        id="eng-segreti"
        label="Segreti legati (facoltativo): NOME@host, uno per riga"
        value={f.riferimentiSegreti}
        onChange={(riferimentiSegreti) => set({ riferimentiSegreti })}
        placeholder={"PORTALE_USER@app.esempio.it\nPORTALE_PASS@app.esempio.it"}
        items={ps.refs}
        errors={ps.errors}
        minClass="max-h-40 min-h-16"
        help={SECRET_REF_HELP}
      />
      <DialogFooter>
        {err && <span className="mr-auto self-center text-xs text-muted-foreground">{err}</span>}
        <Button type="submit" size="sm" disabled={crea.isPending || !!err}>
          {crea.isPending ? <Loader2 className="animate-spin" /> : null} Crea in bozza
        </Button>
      </DialogFooter>
    </form>
  );
}

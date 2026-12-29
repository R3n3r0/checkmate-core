// La scheda di un ingaggio/perimetro (docs/DESIGN-AUDIT-PRODOTTO.md §1/§6):
// nome, team, stato e livello, il perimetro e le finestre, i riferimenti ai
// segreti (SOLO i nomi NOME@host, mai i valori, §2.5) e l'approvazione.
//
// L'approvazione riusa il modo di DecisionPanel (pages/Approvals.tsx): il
// pulsante si mostra solo se can_approve (è in bozza e non l'ha creato chi
// guarda, §2.4); il server lo ricontrolla (ErrAutoApprovazione). Nessun campo
// mostra mai il VALORE di un segreto.

import { useState } from "react";
import { Check, ClipboardList, KeyRound, Loader2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { TeamChip } from "@/components/TeamField";
import { IntrusivityBadge } from "@/components/IntrusivityLegend";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { Engagement, EngagementStatus } from "@/api/types";
import { ENGAGEMENT_STATUS_LABEL, ENGAGEMENT_STATUS_VARIANT } from "@/lib/engagements";
import { formatDate, timeAgo } from "@/lib/format";

const MAX_COMMENTO = 1000;

function StatoBadge({ stato }: { stato: EngagementStatus }) {
  return <Badge variant={ENGAGEMENT_STATUS_VARIANT[stato]}>{ENGAGEMENT_STATUS_LABEL[stato] ?? stato}</Badge>;
}

/** Un elenco di voci come chip monospazio, con "+N" se sono troppe. */
function Chips({ items, max = 8, title }: { items: string[]; max?: number; title?: string }) {
  if (!items.length) return <span className="text-xs text-muted-foreground">nessuna voce</span>;
  const head = items.slice(0, max);
  return (
    <div className="flex flex-wrap gap-1" title={title}>
      {head.map((v) => (
        <span key={v} className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px]">
          {v}
        </span>
      ))}
      {items.length > max && (
        <span className="rounded border px-1.5 py-0.5 text-[11px] text-muted-foreground" title={items.slice(max).join("\n")}>
          +{items.length - max}
        </span>
      )}
    </div>
  );
}

/** Pannello di approvazione, nel modo di DecisionPanel: commento facoltativo + Approva. */
function ApprovaPanel({ e }: { e: Engagement }) {
  const [aperto, setAperto] = useState(false);
  const [commento, setCommento] = useState("");
  const approva = useApiMutation((c: string) => ep.approveEngagement(e.id, c.trim()), {
    invalidate: ["engagements"],
    success: "Ingaggio approvato: da ora i run legati si decidono nel suo perimetro",
  });
  if (e.stato === "draft" && !e.can_approve) {
    return <p className="rounded-md border bg-muted/40 p-2 text-xs text-muted-foreground">Non puoi approvare questo ingaggio: {e.reason}.</p>;
  }
  if (!e.can_approve) return null;
  if (!aperto) {
    return (
      <Button size="sm" variant="outline" onClick={() => setAperto(true)}>
        <Check /> Approva
      </Button>
    );
  }
  return (
    <div className="w-full space-y-2 rounded-md border p-3">
      <Label htmlFor={`commento-${e.id}`} className="text-xs">
        Commento (facoltativo, resta nell'audit)
      </Label>
      <Textarea id={`commento-${e.id}`} value={commento} maxLength={MAX_COMMENTO} rows={2} onChange={(ev) => setCommento(ev.target.value)} />
      <p className="text-xs text-muted-foreground">
        Approvi il perimetro, le finestre e la soglia così come sono: una modifica successiva dell'ingaggio invalida l'approvazione dei run.
      </p>
      <div className="flex gap-2">
        <Button size="sm" disabled={approva.isPending} onClick={() => approva.mutate(commento)}>
          {approva.isPending ? <Loader2 className="animate-spin" /> : <Check />} Attiva l'ingaggio
        </Button>
        <Button size="sm" variant="ghost" disabled={approva.isPending} onClick={() => setAperto(false)}>
          Annulla
        </Button>
      </div>
    </div>
  );
}

export function EngagementCard({ e, onResults }: { e: Engagement; onResults: (id: number) => void }) {
  return (
    <Card className="gap-3">
      <CardHeader className="gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle className="mr-auto text-base">{e.nome}</CardTitle>
          <StatoBadge stato={e.stato} />
          <IntrusivityBadge livello={e.livello} />
          <TeamChip team={e.team} />
        </div>
        {e.descrizione && <p className="text-sm text-muted-foreground">{e.descrizione}</p>}
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {e.stato === "draft" && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-400">
            <span className="font-medium">In bozza:</span> non decide ancora nessun run. Serve l'approvazione di un'altra persona — chi crea l'ingaggio non può approvarlo (§2.4).
            {e.can_approve ? " Puoi approvarlo tu qui sotto." : ""}
          </div>
        )}
        <div className="space-y-1">
          <div className="text-xs font-medium text-muted-foreground">Perimetro ({e.targets.length})</div>
          <Chips items={e.targets} title="Gli host, i domini e le reti che l'ingaggio autorizza" />
        </div>
        <div className="space-y-1">
          <div className="text-xs font-medium text-muted-foreground">Finestre temporali</div>
          {e.finestre.length ? (
            <Chips items={e.finestre} max={6} />
          ) : (
            <span className="text-xs text-muted-foreground">nessuna finestra: vale a ogni ora</span>
          )}
        </div>
        {e.riferimenti_segreti.length > 0 && (
          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <KeyRound className="size-3" /> Segreti legati (solo nomi NOME@host, mai valori)
            </div>
            <Chips items={e.riferimenti_segreti} max={6} title="I nomi dei segreti legati a un host: il valore non lascia mai il server" />
          </div>
        )}
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5 text-xs text-muted-foreground">
          <dt>Versione</dt>
          <dd>v{e.versione}</dd>
          {e.creato_da && (
            <>
              <dt>Creato da</dt>
              <dd title={formatDate(e.created_at)}>{e.creato_da} · {timeAgo(e.created_at)}</dd>
            </>
          )}
          {e.approvato_da && (
            <>
              <dt>Approvato da</dt>
              <dd title={e.approvato_il ? formatDate(e.approvato_il) : undefined}>
                {e.approvato_da}
                {e.approvato_il ? ` · ${timeAgo(e.approvato_il)}` : ""}
              </dd>
            </>
          )}
        </dl>
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <Button size="sm" variant="ghost" onClick={() => onResults(e.id)}>
            <ClipboardList /> Risultati
          </Button>
          <ApprovaPanel e={e} />
        </div>
      </CardContent>
    </Card>
  );
}

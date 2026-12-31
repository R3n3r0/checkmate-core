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
import { ENGAGEMENT_STATUS_KEY, ENGAGEMENT_STATUS_VARIANT } from "@/lib/engagements";
import { formatDate, timeAgo } from "@/lib/format";
import { tr, useT } from "@/lib/i18n";

const MAX_COMMENTO = 1000;

function StatoBadge({ stato }: { stato: EngagementStatus }) {
  const t = useT();
  return <Badge variant={ENGAGEMENT_STATUS_VARIANT[stato]}>{ENGAGEMENT_STATUS_KEY[stato] ? t(ENGAGEMENT_STATUS_KEY[stato]) : stato}</Badge>;
}

/** Un elenco di voci come chip monospazio, con "+N" se sono troppe. */
function Chips({ items, max = 8, title }: { items: string[]; max?: number; title?: string }) {
  const t = useT();
  if (!items.length) return <span className="text-xs text-muted-foreground">{t("eng.noItems")}</span>;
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
  const t = useT();
  const [aperto, setAperto] = useState(false);
  const [commento, setCommento] = useState("");
  const approva = useApiMutation((c: string) => ep.approveEngagement(e.id, c.trim()), {
    invalidate: ["engagements"],
    success: tr("eng.approved"),
  });
  if (e.stato === "draft" && !e.can_approve) {
    return <p className="rounded-md border bg-muted/40 p-2 text-xs text-muted-foreground">{t("eng.cantApprove", { reason: e.reason ?? "" })}</p>;
  }
  if (!e.can_approve) return null;
  if (!aperto) {
    return (
      <Button size="sm" variant="outline" onClick={() => setAperto(true)}>
        <Check /> {t("eng.approve")}
      </Button>
    );
  }
  return (
    <div className="w-full space-y-2 rounded-md border p-3">
      <Label htmlFor={`commento-${e.id}`} className="text-xs">
        {t("eng.commentAudit")}
      </Label>
      <Textarea id={`commento-${e.id}`} value={commento} maxLength={MAX_COMMENTO} rows={2} onChange={(ev) => setCommento(ev.target.value)} />
      <p className="text-xs text-muted-foreground">{t("eng.approveNote")}</p>
      <div className="flex gap-2">
        <Button size="sm" disabled={approva.isPending} onClick={() => approva.mutate(commento)}>
          {approva.isPending ? <Loader2 className="animate-spin" /> : <Check />} {t("eng.activate")}
        </Button>
        <Button size="sm" variant="ghost" disabled={approva.isPending} onClick={() => setAperto(false)}>
          {t("eng.cancel")}
        </Button>
      </div>
    </div>
  );
}

export function EngagementCard({ e, onResults }: { e: Engagement; onResults: (id: number) => void }) {
  const t = useT();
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
            <span className="font-medium">{t("eng.draftBadge")}</span>{t("eng.draftText")}
            {e.can_approve ? t("eng.youCanApprove") : ""}
          </div>
        )}
        <div className="space-y-1">
          <div className="text-xs font-medium text-muted-foreground">{t("eng.perimeter", { n: e.targets.length })}</div>
          <Chips items={e.targets} title={t("eng.perimeterTitle")} />
        </div>
        <div className="space-y-1">
          <div className="text-xs font-medium text-muted-foreground">{t("eng.windows")}</div>
          {e.finestre.length ? (
            <Chips items={e.finestre} max={6} />
          ) : (
            <span className="text-xs text-muted-foreground">{t("eng.noWindow")}</span>
          )}
        </div>
        {e.riferimenti_segreti.length > 0 && (
          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <KeyRound className="size-3" /> {t("eng.secretsBound")}
            </div>
            <Chips items={e.riferimenti_segreti} max={6} title={t("eng.secretsTitle")} />
          </div>
        )}
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5 text-xs text-muted-foreground">
          <dt>{t("eng.version")}</dt>
          <dd>v{e.versione}</dd>
          {e.creato_da && (
            <>
              <dt>{t("eng.createdBy")}</dt>
              <dd title={formatDate(e.created_at)}>{e.creato_da} · {timeAgo(e.created_at)}</dd>
            </>
          )}
          {e.approvato_da && (
            <>
              <dt>{t("eng.approvedBy")}</dt>
              <dd title={e.approvato_il ? formatDate(e.approvato_il) : undefined}>
                {e.approvato_da}
                {e.approvato_il ? ` · ${timeAgo(e.approvato_il)}` : ""}
              </dd>
            </>
          )}
        </dl>
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <Button size="sm" variant="ghost" onClick={() => onResults(e.id)}>
            <ClipboardList /> {t("eng.results")}
          </Button>
          <ApprovaPanel e={e} />
        </div>
      </CardContent>
    </Card>
  );
}

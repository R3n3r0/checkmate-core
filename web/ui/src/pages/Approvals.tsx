// Richieste di approvazione dei nodi approval-gate: quelle aperte, dalla più
// vicina alla scadenza, e lo storico con chi ha deciso, da dove e con quale
// commento. Una richiesta si apre dal link della notifica
// (/approvals?id=N) o dal run in attesa (/approvals?run_id=N). Decide chi ha
// il ruolo della richiesta: il server lo ricontrolla, qui i pulsanti si
// mostrano solo se can_decide.

import { useState } from "react";
import { useSearchParams } from "react-router";
import { Hourglass, X } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useApprovals } from "@/hooks/api";
import { useT } from "@/lib/i18n";
import { ApprovalsList } from "./approvals/approvals-list";
import { ApprovalSheet } from "./approvals/approval-sheet";

export { ApprovalBadge } from "./approvals/approval-badge";

export default function Approvals() {
  const t = useT();
  const [sp, setSp] = useSearchParams();
  const [tab, setTab] = useState<"pending" | "">(sp.get("run_id") ? "" : "pending");
  const runId = Number(sp.get("run_id")) || undefined;
  const openId = Number(sp.get("id")) || null;
  const q = useApprovals(tab, runId);
  const apri = (id: number | null) => {
    const next = new URLSearchParams(sp);
    if (id == null) next.delete("id");
    else next.set("id", String(id));
    setSp(next);
  };
  return (
    <>
      <PageHeader
        title={t("nav.approvals")}
        description={t("apr.subtitle")}
        actions={
          q.data ? (
            <span className="inline-flex items-center gap-1.5 text-sm text-muted-foreground">
              <Hourglass className="size-4" /> {q.data.pending === 1 ? t("apr.pending1", { n: q.data.pending }) : t("apr.pendingN", { n: q.data.pending })}
            </span>
          ) : null
        }
      />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Tabs value={tab || "all"} onValueChange={(v) => setTab(v === "pending" ? "pending" : "")}>
          <TabsList>
            <TabsTrigger value="pending">{t("apr.tabPending")}</TabsTrigger>
            <TabsTrigger value="all">{t("apr.tabAll")}</TabsTrigger>
          </TabsList>
        </Tabs>
        {runId && (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              const next = new URLSearchParams(sp);
              next.delete("run_id");
              setSp(next);
            }}
          >
            {t("apr.runN", { id: runId })} <X />
          </Button>
        )}
      </div>
      <Card className="gap-0 overflow-hidden p-0">
        <ApprovalsList tab={tab} data={q.data} error={q.error} isPlaceholderData={q.isPlaceholderData} onRetry={() => q.refetch()} onOpen={apri} />
      </Card>
      <ApprovalSheet id={openId} onClose={() => apri(null)} />
    </>
  );
}

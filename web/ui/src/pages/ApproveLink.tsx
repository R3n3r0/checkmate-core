// Pagina dei link firmati di approval-gate: /approve#t=<token>. Si apre da
// un'email o da un messaggio, senza login, fuori dalla struttura della
// console. Il token sta nel frammento, che il browser non manda al server:
// la pagina lo legge, lo toglie dall'indirizzo (non resta nella cronologia)
// e mostra cosa il link decide. Decide solo quando la persona conferma, con
// una POST: un'anteprima automatica del link non decide nulla.

import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { CheckCircle2, Hourglass, Loader2, XCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useApiQuery } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { ApprovalLink } from "@/api/types";
import { APPROVAL_STATUS_KEY, expiresIn, prettySummary, tokenFromHash } from "@/lib/approvals";
import { errorText, formatDate } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

// Il token si legge una volta, prima del primo render, e si toglie
// dall'indirizzo.
function leggiToken(): string {
  const t = tokenFromHash(window.location.hash);
  if (window.location.hash) window.history.replaceState(null, "", window.location.pathname);
  return t;
}

function Esito({ link }: { link: ApprovalLink }) {
  const t = useT();
  const ok = link.status === "approved";
  const Icon = ok ? CheckCircle2 : link.status === "pending" ? Hourglass : XCircle;
  const stato = APPROVAL_STATUS_KEY[link.status] ? t(APPROVAL_STATUS_KEY[link.status]).toLowerCase() : link.status;
  return (
    <div className={cn("flex items-center gap-2 rounded-md border p-3 text-sm", ok ? "border-emerald-500/40 text-emerald-600" : "border-border text-muted-foreground")}>
      <Icon className="size-4 shrink-0" />
      <span>
        {t("auth.al.requestStatus", { status: stato })}
        {link.decided_by ? t("auth.al.by", { who: link.decided_by }) : ""}
        {link.decided_at ? t("auth.al.at", { date: formatDate(link.decided_at) }) : ""}
        {t("auth.al.outcomeTail")}
      </span>
    </div>
  );
}

export default function ApproveLink() {
  const t = useT();
  const [token] = useState(leggiToken);
  const [commento, setCommento] = useState("");
  const q = useApiQuery(["approval-link", token], () => ep.inspectApprovalLink(token), { enabled: !!token, retry: false, staleTime: Infinity });
  const decide = useMutation({ mutationFn: () => ep.decideApprovalLink(token, commento.trim()) });
  const link = decide.data ?? q.data;
  const approva = link?.decision === "approved";

  return (
    <div className="flex min-h-dvh items-start justify-center bg-background p-4 sm:items-center">
      <Card className="w-full max-w-lg">
        <CardHeader>
          <CardDescription>{t("auth.al.header")}</CardDescription>
          <CardTitle className="text-lg">{link?.title ?? t("auth.al.fallbackTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          {!token ? (
            <p className="text-muted-foreground">{t("auth.al.incomplete")}</p>
          ) : q.error ? (
            <p className="text-sev-critical">{errorText(q.error)}{t("auth.al.errTail")}</p>
          ) : !link ? (
            <p className="flex items-center gap-2 text-muted-foreground">
              <Loader2 className="size-4 animate-spin" /> {t("auth.al.verifying")}
            </p>
          ) : (
            <>
              {link.message && <p className="whitespace-pre-wrap">{link.message}</p>}
              {link.summary && (
                <pre className="max-h-64 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">{prettySummary(link.summary)}</pre>
              )}
              {link.status === "pending" && !decide.data ? (
                <>
                  <p className={cn("font-medium", approva ? "text-emerald-600" : "text-sev-critical")}>
                    {t("auth.al.linkDecides", { verb: approva ? t("auth.al.approveWord") : t("auth.al.rejectWord"), rel: expiresIn(link.expires_at), date: formatDate(link.expires_at) })}
                  </p>
                  <div className="space-y-1.5">
                    <Label htmlFor="commento" className="text-xs">
                      {t("auth.al.commentOptional")}
                    </Label>
                    <Textarea id="commento" rows={3} maxLength={1000} value={commento} onChange={(e) => setCommento(e.target.value)} />
                  </div>
                  {decide.error && <p className="text-xs text-sev-critical">{errorText(decide.error)}</p>}
                </>
              ) : (
                <Esito link={link} />
              )}
            </>
          )}
        </CardContent>
        {link?.status === "pending" && !decide.data && (
          <CardFooter>
            <Button variant={approva ? "default" : "destructive"} disabled={decide.isPending} onClick={() => decide.mutate()}>
              {decide.isPending ? <Loader2 className="animate-spin" /> : approva ? <CheckCircle2 /> : <XCircle />}
              {t("auth.al.confirm", { verb: approva ? t("auth.al.approveLc") : t("auth.al.rejectLc") })}
            </Button>
          </CardFooter>
        )}
      </Card>
    </div>
  );
}

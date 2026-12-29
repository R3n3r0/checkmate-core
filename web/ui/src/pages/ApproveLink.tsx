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
import { APPROVAL_LABEL, expiresIn, prettySummary, tokenFromHash } from "@/lib/approvals";
import { errorText, formatDate } from "@/lib/format";
import { cn } from "@/lib/utils";

// Il token si legge una volta, prima del primo render, e si toglie
// dall'indirizzo.
function leggiToken(): string {
  const t = tokenFromHash(window.location.hash);
  if (window.location.hash) window.history.replaceState(null, "", window.location.pathname);
  return t;
}

function Esito({ link }: { link: ApprovalLink }) {
  const ok = link.status === "approved";
  const Icon = ok ? CheckCircle2 : link.status === "pending" ? Hourglass : XCircle;
  return (
    <div className={cn("flex items-center gap-2 rounded-md border p-3 text-sm", ok ? "border-emerald-500/40 text-emerald-600" : "border-border text-muted-foreground")}>
      <Icon className="size-4 shrink-0" />
      <span>
        Richiesta {APPROVAL_LABEL[link.status]?.toLowerCase() ?? link.status}
        {link.decided_by ? ` da ${link.decided_by}` : ""}
        {link.decided_at ? `, il ${formatDate(link.decided_at)}` : ""}. Il workflow prosegue da solo: puoi chiudere questa pagina.
      </span>
    </div>
  );
}

export default function ApproveLink() {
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
          <CardDescription>checkmate · richiesta di approvazione</CardDescription>
          <CardTitle className="text-lg">{link?.title ?? "Link di approvazione"}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          {!token ? (
            <p className="text-muted-foreground">Il link è incompleto: aprilo di nuovo dal messaggio, per intero.</p>
          ) : q.error ? (
            <p className="text-sev-critical">{errorText(q.error)}. Se la richiesta è ancora aperta, decidi dalla pagina Approvazioni della console.</p>
          ) : !link ? (
            <p className="flex items-center gap-2 text-muted-foreground">
              <Loader2 className="size-4 animate-spin" /> Verifica del link…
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
                    Questo link {approva ? "APPROVA" : "RIFIUTA"} la richiesta. Scade {expiresIn(link.expires_at)} ({formatDate(link.expires_at)}) e vale una volta sola.
                  </p>
                  <div className="space-y-1.5">
                    <Label htmlFor="commento" className="text-xs">
                      Commento (facoltativo)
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
              Conferma: {approva ? "approva" : "rifiuta"}
            </Button>
          </CardFooter>
        )}
      </Card>
    </div>
  );
}

import { useState } from "react";
import { Check, Loader2, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { Approval } from "@/api/types";
import { tr, useT } from "@/lib/i18n";

const MAX_COMMENTO = 1000;

export function DecisionPanel({ a, onDone }: { a: Approval; onDone: () => void }) {
  const t = useT();
  const [commento, setCommento] = useState("");
  const decide = useApiMutation((d: "approve" | "reject") => ep.decideApproval(a.id, d, commento.trim()), {
    invalidate: ["approvals", "runs", "run"],
    success: (r) => (r.status === "approved" ? tr("apr.approved") : tr("apr.rejected")),
  });
  if (!a.can_decide) {
    return a.status === "pending" ? <p className="rounded-md border bg-muted/40 p-2 text-xs text-muted-foreground">{t("apr.cantDecide", { reason: a.reason ?? "" })}</p> : null;
  }
  return (
    <div className="space-y-2 rounded-md border p-3">
      <Label htmlFor="commento" className="text-xs">
        {t("apr.comment")}
      </Label>
      <Textarea id="commento" value={commento} maxLength={MAX_COMMENTO} rows={3} onChange={(e) => setCommento(e.target.value)} />
      <div className="flex gap-2">
        <Button size="sm" disabled={decide.isPending} onClick={() => decide.mutate("approve", { onSuccess: onDone })}>
          {decide.isPending ? <Loader2 className="animate-spin" /> : <Check />} {t("apr.approve")}
        </Button>
        <Button size="sm" variant="outline" className="text-sev-critical" disabled={decide.isPending} onClick={() => decide.mutate("reject", { onSuccess: onDone })}>
          <X /> {t("apr.reject")}
        </Button>
      </div>
    </div>
  );
}

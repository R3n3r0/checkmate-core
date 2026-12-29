import { Link } from "react-router";
import { Ban, Hourglass, ShieldCheck } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import type { DashboardSummary } from "@/api/types";

/** Finestra dei rischi accettati «in scadenza», come findings.ExpiringDays. */
const ExpiringDays = 30;

/** Contatore del triage, con il link alla vista dei finding corrispondente. */
function TriageTile({ to, label, hint, value, icon: Icon, cls, alert }: { to: string; label: string; hint: string; value: number | undefined; icon: typeof Ban; cls: string; alert?: boolean }) {
  return (
    <Link to={to} className="group" title={hint}>
      <Card className="gap-2 py-4 transition-colors group-hover:border-foreground/20">
        <CardHeader className="px-4">
          <CardDescription>{label}</CardDescription>
        </CardHeader>
        <CardContent className="flex items-end justify-between px-4">
          <span className={cn("text-2xl font-semibold tabular-nums", alert && (value ?? 0) > 0 && "text-sev-medium")}>{value ?? "–"}</span>
          <Icon className={cn("size-5", cls)} />
        </CardContent>
      </Card>
    </Link>
  );
}

export function TriageTiles({ d }: { d: DashboardSummary | undefined }) {
  return (
    <div className="mt-4 grid gap-3 sm:grid-cols-3">
      <TriageTile
        to="/findings?triage=accepted_risk"
        label="Rischi accettati"
        hint="Finding aperti con rischio accettato non scaduto: esclusi dagli aperti e dalle scadenze SLA"
        value={d?.accepted_total}
        icon={ShieldCheck}
        cls="text-amber-500"
      />
      <TriageTile
        to="/findings?triage=false_positive"
        label="Falsi positivi"
        hint="Finding aperti segnati come falsi positivi: esclusi dagli aperti e dalle scadenze SLA"
        value={d?.false_positive_total}
        icon={Ban}
        cls="text-violet-500"
      />
      <TriageTile
        to={`/findings?triage=accepted_risk&expires_within=${ExpiringDays}`}
        label={`Accettati in scadenza (${ExpiringDays} giorni)`}
        hint="Rischi accettati che tornano da valutare nei prossimi 30 giorni: vanno rivisti o rinnovati"
        value={d?.accepted_expiring_30d}
        icon={Hourglass}
        cls="text-sev-medium"
        alert
      />
    </div>
  );
}

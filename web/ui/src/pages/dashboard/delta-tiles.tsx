import { Link } from "react-router";
import { AlarmClock, ArrowDownRight, ArrowUpRight } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";
import type { DashboardSummary } from "@/api/types";

export function DeltaTiles({ d }: { d: DashboardSummary | undefined }) {
  const t = useT();
  return (
    <div className="grid gap-4">
      <Card className="gap-2">
        <CardHeader>
          <CardDescription>{t("dash.delta.new24h")}</CardDescription>
        </CardHeader>
        <CardContent className="flex items-end justify-between">
          <span className="text-3xl font-semibold tabular-nums">{d?.new_last_24h ?? "–"}</span>
          <ArrowUpRight className="size-6 text-sev-high" />
        </CardContent>
      </Card>
      <Card className="gap-2">
        <CardHeader>
          <CardDescription>{t("dash.delta.resolved24h")}</CardDescription>
        </CardHeader>
        <CardContent className="flex items-end justify-between">
          <span className="text-3xl font-semibold tabular-nums">{d?.resolved_last_24h ?? "–"}</span>
          <ArrowDownRight className="size-6 text-emerald-500" />
        </CardContent>
      </Card>
      <Link to="/findings?overdue=1" className="group" title={t("dash.delta.overdueTip")}>
        <Card className="gap-2 transition-colors group-hover:border-foreground/20">
          <CardHeader>
            <CardDescription>{t("dash.delta.overdue")}</CardDescription>
          </CardHeader>
          <CardContent className="flex items-end justify-between">
            <span className={cn("text-3xl font-semibold tabular-nums", (d?.overdue_total ?? 0) > 0 && "text-sev-critical")}>{d?.overdue_total ?? "–"}</span>
            <AlarmClock className="size-6 text-sev-critical" />
          </CardContent>
        </Card>
      </Link>
    </div>
  );
}

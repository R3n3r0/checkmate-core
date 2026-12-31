import { Link } from "react-router";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { CriticalityBadge, SeverityBadge } from "@/components/badges";
import { EmptyState } from "@/components/states";
import { NO_HOST, endpointsLabel, hostFilterValue, hostLabel } from "@/lib/hosts";
import { useT } from "@/lib/i18n";
import type { DashboardSummary } from "@/api/types";

export function TopHostsCard({ d }: { d: DashboardSummary | undefined }) {
  const t = useT();
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">{t("dash.topHosts")}</CardTitle>
        <CardDescription>
          {t("dash.topHostsDescPre")}
          <Link to="/hosts" className="underline underline-offset-2">{t("nav.assets")}</Link>
          {t("dash.topHostsDescPost")}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {!d ? (
          <Skeleton className="h-40" />
        ) : !d.top_assets?.length ? (
          <EmptyState title={t("dash.noOpenHosts")} />
        ) : (
          <ul className="divide-y">
            {d.top_assets.map((a) => (
              <li key={a.asset || NO_HOST} className="flex items-center gap-3 py-2">
                <Link
                  to={`/findings?host=${encodeURIComponent(hostFilterValue(a.asset))}&status=open`}
                  className="min-w-0 flex-1 truncate font-mono text-sm hover:underline"
                  title={a.asset ? undefined : t("dash.nonHostTip")}
                >
                  {hostLabel(a.asset)}
                </Link>
                {a.owner && (
                  <span className="hidden max-w-32 truncate text-xs text-muted-foreground sm:inline" title={t("badge.ownerPrefix", { owner: a.owner })}>
                    {a.owner}
                  </span>
                )}
                <CriticalityBadge criticality={a.criticality} />
                {a.endpoints != null && <span className="text-xs text-muted-foreground">{endpointsLabel(a.endpoints)}</span>}
                <SeverityBadge severity={a.max_severity} />
                <span className="w-16 text-right text-sm tabular-nums text-muted-foreground">{t("dash.openCount", { n: a.open })}</span>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

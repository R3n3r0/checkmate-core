import { Link } from "react-router";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { RunStatusBadge } from "@/components/badges";
import { EmptyState } from "@/components/states";
import { timeAgo } from "@/lib/format";
import type { DashboardSummary } from "@/api/types";

export function RecentRunsCard({ d }: { d: DashboardSummary | undefined }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">Esecuzioni recenti</CardTitle>
      </CardHeader>
      <CardContent>
        {!d ? (
          <Skeleton className="h-40" />
        ) : !d.recent_runs?.length ? (
          <EmptyState title="Nessuna esecuzione" />
        ) : (
          <ul className="divide-y">
            {d.recent_runs.map((r) => (
              <li key={r.run_id} className="flex items-center gap-3 py-2">
                <RunStatusBadge status={r.status} />
                <Link to={`/workflows/${r.workflow_id}`} className="min-w-0 flex-1 truncate text-sm hover:underline">
                  {r.workflow_name}
                </Link>
                <Link to={`/runs/${r.run_id}`} className="font-mono text-xs text-muted-foreground hover:text-foreground hover:underline" title="Apri il risultato dell'esecuzione">
                  #{r.run_id}
                </Link>
                <span className="w-24 text-right text-xs text-muted-foreground">{timeAgo(r.created_at)}</span>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

import { PageHeader } from "@/components/layout/AppShell";
import { TrendChart } from "@/components/TrendChart";
import { ErrorState } from "@/components/states";
import { useDashboard } from "@/hooks/api";
import { useT } from "@/lib/i18n";
import { KpiGrid } from "./dashboard/kpi-cards";
import { SeverityChartCard } from "./dashboard/severity-chart";
import { DeltaTiles } from "./dashboard/delta-tiles";
import { TriageTiles } from "./dashboard/triage-tiles";
import { TopHostsCard } from "./dashboard/top-hosts";
import { RecentRunsCard } from "./dashboard/recent-runs";
import { InventoryCounters } from "./dashboard/inventory-counters";

export default function Dashboard() {
  const t = useT();
  const q = useDashboard();
  const d = q.data;

  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;

  return (
    <>
      <PageHeader title={t("nav.dashboard")} description={t("dash.subtitle")} />

      <KpiGrid d={d} />

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <SeverityChartCard d={d} />
        <DeltaTiles d={d} />
      </div>

      {/* Triage: fuori dai contatori degli aperti, contati qui. */}
      <TriageTiles d={d} />

      <div className="mt-4">
        <TrendChart />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <TopHostsCard d={d} />
        <RecentRunsCard d={d} />
      </div>

      <InventoryCounters d={d} />
    </>
  );
}

import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip as HintTooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { SEVERITIES, SEVERITY_CLASSES, SEVERITY_KEY, severityVar } from "@/lib/severity";
import { endpointsLabel } from "@/lib/hosts";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";
import type { DashboardSummary } from "@/api/types";
import type { Severity } from "@/api/types";

function ChartTooltip({ active, payload }: { active?: boolean; payload?: { payload: { sev: Severity; n: number } }[] }) {
  const t = useT();
  if (!active || !payload?.length) return null;
  const d = payload[0].payload;
  return (
    <div className="rounded-md border bg-popover px-2.5 py-1.5 text-xs shadow-md">
      <span className={cn("mr-1.5 inline-block size-2 rounded-full", SEVERITY_CLASSES[d.sev].dot)} />
      {t(SEVERITY_KEY[d.sev])}: <b className="tabular-nums">{d.n}</b>
    </div>
  );
}

export function SeverityChartCard({ d }: { d: DashboardSummary | undefined }) {
  const t = useT();
  const chart = SEVERITIES.map((s) => ({ sev: s, label: t(SEVERITY_KEY[s]), n: d?.open_by_severity?.[s] ?? 0 }));
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle className="text-sm">{t("dash.openBySeverity")}</CardTitle>
        <CardDescription>
          {d ? (
            <HintTooltip>
              <TooltipTrigger asChild>
                <span className="cursor-help">
                  {t("dash.openOnHosts", { open: d.open_total, hosts: d.finding_hosts ?? d.assets })}
                </span>
              </TooltipTrigger>
              <TooltipContent>
                {d.endpoints != null ? t("dash.endpointsUnder", { eps: endpointsLabel(d.endpoints) }) : t("dash.endpointsNA")}
              </TooltipContent>
            </HintTooltip>
          ) : (
            " "
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {d ? (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chart} layout="vertical" margin={{ left: 8, right: 24 }} barCategoryGap={6}>
                <XAxis type="number" allowDecimals={false} tickLine={false} axisLine={false} fontSize={11} stroke="var(--muted-foreground)" />
                <YAxis type="category" dataKey="label" width={60} tickLine={false} axisLine={false} fontSize={12} stroke="var(--muted-foreground)" />
                <Tooltip cursor={{ fill: "var(--accent)", opacity: 0.4 }} content={<ChartTooltip />} />
                <Bar dataKey="n" radius={[0, 4, 4, 0]} maxBarSize={26} label={{ position: "right", fontSize: 11, fill: "var(--muted-foreground)" }}>
                  {chart.map((c) => (
                    <Cell key={c.sev} fill={severityVar(c.sev)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <Skeleton className="h-56" />
        )}
      </CardContent>
    </Card>
  );
}

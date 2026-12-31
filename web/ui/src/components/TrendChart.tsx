// Andamento dei finding aperti per gravità (GET /api/findings/trend), sulla
// Dashboard: aree impilate con recharts, come il grafico a barre accanto, e
// la variazione sul periodo scelto. I giorni passati sono ricostruiti da
// first_seen e resolved_at: la nota del server sta nel tooltip del titolo.

import { useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Info } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorState } from "@/components/states";
import { Tooltip as HintTooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useFindingTrend } from "@/hooks/api";
import { SEVERITIES, SEVERITY_CLASSES, SEVERITY_KEY, severityVar } from "@/lib/severity";
import { DEFAULT_TREND_DAYS, TREND_PERIODS, deltaLabel, trendDelta, trendRows, type TrendRow } from "@/lib/trend";
import { cn } from "@/lib/utils";
import { tr, useT } from "@/lib/i18n";

function TrendTooltip({ active, payload }: { active?: boolean; payload?: { payload: TrendRow }[] }) {
  if (!active || !payload?.length) return null;
  const r = payload[0].payload;
  return (
    <div className="rounded-md border bg-popover px-2.5 py-1.5 text-xs shadow-md">
      <div className="mb-1 font-medium">
        {r.date} · <span className="tabular-nums">{r.total}</span> {tr("tc.open")}
      </div>
      {SEVERITIES.filter((s) => r[s] > 0).map((s) => (
        <div key={s} className="flex items-center gap-1.5">
          <span className={cn("inline-block size-2 rounded-full", SEVERITY_CLASSES[s].dot)} />
          {tr(SEVERITY_KEY[s])}: <b className="tabular-nums">{r[s]}</b>
        </div>
      ))}
    </div>
  );
}

export function TrendChart() {
  const t = useT();
  const [days, setDays] = useState<number>(DEFAULT_TREND_DAYS);
  const q = useFindingTrend(days);
  const rows = trendRows(q.data);
  const d = trendDelta(q.data);

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-2">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-1.5 text-sm">
            {t("tc.title")}
            {q.data?.approximation && (
              <HintTooltip>
                <TooltipTrigger asChild>
                  <Info className="size-3.5 cursor-help text-muted-foreground" aria-label={t("tc.howCalc")} />
                </TooltipTrigger>
                <TooltipContent className="max-w-xs">{q.data.approximation}</TooltipContent>
              </HintTooltip>
            )}
          </CardTitle>
          <CardDescription>
            {d ? (
              <>
                {t("tc.deltaPre", { last: d.last })}
                <span className={cn("tabular-nums", d.delta > 0 && "text-sev-high", d.delta < 0 && "text-emerald-500")}>{deltaLabel(d.delta)}</span>{t("tc.deltaPost", { days, first: d.first })}
              </>
            ) : (
              " "
            )}
          </CardDescription>
        </div>
        <div className="flex gap-1" role="group" aria-label={t("tc.period")}>
          {TREND_PERIODS.map((p) => (
            <Button key={p} size="sm" variant={p === days ? "secondary" : "ghost"} className="h-7 px-2 text-xs" aria-pressed={p === days} onClick={() => setDays(p)}>
              {p === 365 ? t("tc.year") : t("tc.days", { n: p })}
            </Button>
          ))}
        </div>
      </CardHeader>
      <CardContent>
        {q.error ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        ) : !q.data ? (
          <Skeleton className="h-56" />
        ) : (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={rows} margin={{ left: 0, right: 12, top: 4 }}>
                <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 3" />
                <XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={11} stroke="var(--muted-foreground)" minTickGap={24} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} fontSize={11} width={32} stroke="var(--muted-foreground)" />
                <Tooltip content={<TrendTooltip />} />
                {/* Dalla meno grave alla più grave: la critica sta in cima alla pila. */}
                {[...SEVERITIES].reverse().map((s) => (
                  <Area
                    key={s}
                    type="monotone"
                    dataKey={s}
                    name={t(SEVERITY_KEY[s])}
                    stackId="open"
                    stroke={severityVar(s)}
                    fill={severityVar(s)}
                    fillOpacity={0.35}
                    strokeWidth={1.5}
                    isAnimationActive={false}
                  />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

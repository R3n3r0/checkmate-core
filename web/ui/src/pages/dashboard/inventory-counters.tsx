import { Link } from "react-router";
import { Boxes, Puzzle, Server, Workflow } from "lucide-react";
import type { DashboardSummary } from "@/api/types";

export function InventoryCounters({ d }: { d: DashboardSummary | undefined }) {
  const items = [
    { label: "Host", v: d?.hosts, icon: Server, to: "/inventory" },
    { label: "Host con finding", v: d ? (d.finding_hosts ?? d.assets) : undefined, icon: Boxes, to: "/findings" },
    { label: "Workflow", v: d?.workflows, icon: Workflow, to: "/workflows" },
    { label: "Plugin", v: d?.plugins, icon: Puzzle, to: "/plugins" },
  ];
  return (
    <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
      {items.map((x) => (
        <Link key={x.label} to={x.to} className="flex items-center gap-3 rounded-lg border bg-card px-4 py-3 transition-colors hover:border-foreground/20">
          <x.icon className="size-4 text-muted-foreground" />
          <span className="text-sm text-muted-foreground">{x.label}</span>
          <span className="ml-auto text-lg font-semibold tabular-nums">{x.v ?? "–"}</span>
        </Link>
      ))}
    </div>
  );
}

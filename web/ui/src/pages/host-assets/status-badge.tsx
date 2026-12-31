import type { AssetStatus } from "@/api/types";
import { ASSET_STATUS_KEY } from "@/lib/assets";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

const STATUS_CLASS: Record<AssetStatus, string> = {
  confirmed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-500",
  discovered: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  excluded: "bg-muted text-muted-foreground",
};

export function StatusBadge({ status }: { status: AssetStatus }) {
  const t = useT();
  return <span className={cn("inline-flex items-center rounded-md border px-1.5 py-0.5 text-[11px] whitespace-nowrap", STATUS_CLASS[status])}>{t(ASSET_STATUS_KEY[status])}</span>;
}

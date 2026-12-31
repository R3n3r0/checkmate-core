import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export const CHIP =
  "inline-flex max-w-48 items-center gap-1 rounded-full border bg-muted/50 px-1.5 text-[11px] leading-5 text-muted-foreground";

/** Un chip cliccabile (per filtrare) se c'è onPick, statico altrimenti. */
export function Chip({ title, onPick, mono, icon: Icon, children }: { title: string; onPick?: () => void; mono?: boolean; icon: LucideIcon; children: string }) {
  const t = useT();
  const body = (
    <>
      <Icon className="size-3 shrink-0" />
      <span className="truncate">{children}</span>
    </>
  );
  if (!onPick) {
    return (
      <span className={cn(CHIP, mono && "font-mono")} title={title}>
        {body}
      </span>
    );
  }
  return (
    <button
      type="button"
      className={cn(CHIP, mono && "font-mono", "cursor-pointer hover:text-foreground")}
      title={t("badge.filterHint", { title })}
      onClick={(e) => {
        e.stopPropagation();
        onPick();
      }}
    >
      {body}
    </button>
  );
}

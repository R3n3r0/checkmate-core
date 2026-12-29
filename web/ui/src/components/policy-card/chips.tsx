import { cn } from "@/lib/utils";
import { type ChipKind, type RuleChip } from "@/lib/policy";

export const CHIP: Record<ChipKind, string> = {
  outcome: "border-sev-medium/50 text-sev-medium",
  team: "",
  except: "border-dashed",
  effect: "font-mono",
  origin: "",
  secret: "font-mono",
  window: "font-mono border-amber-500/40",
  shared: "border-primary/40 text-primary",
  target: "font-mono",
  more: "border-dashed",
};

/** I chip di una regola o di un ambito, nello stile per tipo. */
export function PolicyChips({ chips }: { chips: RuleChip[] }) {
  return (
    <>
      {chips.map((c, i) => (
        <span
          key={`${c.kind}-${c.label}-${i}`}
          className={cn("inline-flex items-center rounded border px-1.5 text-[11px] text-muted-foreground", CHIP[c.kind])}
          title={c.title}
        >
          {c.label}
        </span>
      ))}
    </>
  );
}

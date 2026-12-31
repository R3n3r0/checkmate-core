import type { Criticality, RunStatus, Severity, TriageState } from "@/api/types";
import { cn } from "@/lib/utils";
import { SEVERITY_CLASSES, SEVERITY_KEY } from "@/lib/severity";
import { CRITICALITY_KEY, isCriticality } from "@/lib/assets";
import { TRIAGE_CLASSES, TRIAGE_KEY } from "@/lib/triage";
import { AlarmClock, ClipboardCheck, Flag, Tag, User } from "lucide-react";
import { useT } from "@/lib/i18n";
import { Chip } from "@/components/badges/chip";
import { RUN_STYLE } from "@/components/badges/run-style";

export { SeverityStrip, TriageStrip } from "@/components/badges/strips";

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const t = useT();
  const c = SEVERITY_CLASSES[severity] ?? SEVERITY_CLASSES.info;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        c.soft,
        c.text,
        c.border,
        className,
      )}
    >
      <span className={cn("size-1.5 rounded-full", c.dot)} />
      {t(SEVERITY_KEY[severity] ?? severity)}
    </span>
  );
}

export function SeverityDot({ severity, className }: { severity: Severity; className?: string }) {
  return <span className={cn("inline-block size-2 rounded-full", SEVERITY_CLASSES[severity]?.dot, className)} />;
}

export function RunStatusBadge({ status, className }: { status: RunStatus | string; className?: string }) {
  const t = useT();
  const s = RUN_STYLE[status as RunStatus] ?? RUN_STYLE.PENDING;
  return (
    <span className={cn("inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-xs font-medium whitespace-nowrap", s.cls, className)}>
      <s.Icon className={cn("size-3", status === "RUNNING" && "animate-spin")} />
      {t(`run.status.${status}`)}
    </span>
  );
}

export function FindingStatusBadge({ status }: { status: "open" | "resolved" }) {
  const t = useT();
  return status === "open" ? (
    <span className="inline-flex items-center rounded-md border border-sev-high/30 bg-sev-high/10 px-1.5 py-0.5 text-xs font-medium text-sev-high">{t("badge.finding.open")}</span>
  ) : (
    <span className="inline-flex items-center rounded-md border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-xs font-medium text-emerald-500">{t("badge.finding.resolved")}</span>
  );
}

/** Finding aperto oltre la scadenza SLA. */
export function OverdueBadge({ className, title }: { className?: string; title?: string }) {
  const t = useT();
  return (
    <span
      title={title}
      className={cn("inline-flex items-center gap-1 rounded-md border border-sev-critical/40 bg-sev-critical/10 px-1.5 py-0.5 text-xs font-medium whitespace-nowrap text-sev-critical", className)}
    >
      <AlarmClock className="size-3" />
      {t("badge.overdue")}
    </span>
  );
}

/** Stato di triage di un finding; niente per "da valutare", salvo con showNone. */
export function TriageBadge({ state, className, title, showNone }: { state: TriageState | undefined; className?: string; title?: string; showNone?: boolean }) {
  const t = useT();
  const s = state ?? "none";
  if (s === "none" && !showNone) return null;
  return (
    <span
      title={title ?? t("badge.triagePrefix", { label: t(TRIAGE_KEY[s]) })}
      className={cn("inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap", TRIAGE_CLASSES[s], className)}
    >
      <ClipboardCheck className="size-3" />
      {t(TRIAGE_KEY[s])}
    </span>
  );
}

/**
 * Criticità di un host, data dall'utente: stessi colori delle gravità ma con
 * la bandierina, perché non va confusa con la gravità di un finding. Niente
 * se non è assegnata.
 */
export function CriticalityBadge({ criticality, className }: { criticality: Criticality | "" | null | undefined; className?: string }) {
  const t = useT();
  if (!isCriticality(criticality)) return null;
  const c = SEVERITY_CLASSES[criticality];
  return (
    <span
      title={t("badge.criticalityPrefix", { label: t(CRITICALITY_KEY[criticality]) })}
      className={cn("inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap", c.text, c.border, className)}
    >
      <Flag className="size-3" />
      {t(CRITICALITY_KEY[criticality])}
    </span>
  );
}

/** Proprietario e tag di un host come chip; onOwner e onTag li rendono cliccabili. */
export function OwnerTagChips({
  owner,
  tags,
  onOwner,
  onTag,
  className,
}: {
  owner?: string;
  tags?: string[] | null;
  onOwner?: (owner: string) => void;
  onTag?: (tag: string) => void;
  className?: string;
}) {
  const tr = useT();
  if (!owner && !tags?.length) return null;
  return (
    <span className={cn("flex flex-wrap items-center gap-1", className)}>
      {owner && (
        <Chip title={tr("badge.ownerPrefix", { owner })} icon={User} onPick={onOwner && (() => onOwner(owner))}>
          {owner}
        </Chip>
      )}
      {(tags ?? []).map((tag) => (
        <Chip key={tag} title={tr("badge.tagPrefix", { tag })} icon={Tag} mono onPick={onTag && (() => onTag(tag))}>
          {tag}
        </Chip>
      ))}
    </span>
  );
}

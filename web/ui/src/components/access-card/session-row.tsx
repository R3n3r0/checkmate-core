import { Button } from "@/components/ui/button";
import { TeamChip } from "@/components/TeamField";
import { timeAgo } from "@/lib/format";
import type { SsoSession } from "./api";
import { useT } from "@/lib/i18n";

/** Una riga delle sessioni SSO: identità, team e i bottoni di chiusura. */
export function SessionRow({ x, closing, onClose }: { x: SsoSession; closing: boolean; onClose: (arg: { id: number; all: boolean }) => void }) {
  const t = useT();
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
      <span className="font-medium">{x.email || x.name || x.subject}</span>
      <span className="text-xs">{x.role}</span>
      {x.teams.map((tm) => (
        <TeamChip key={tm} team={tm} />
      ))}
      <span className="text-xs text-muted-foreground">{t("acc.activeAgo", { ago: timeAgo(x.last_seen) })}</span>
      <span className="text-xs text-muted-foreground">{x.revalidated_at ? t("acc.recheckedAgo", { ago: timeAgo(x.revalidated_at) }) : t("acc.fromLogin")}</span>
      <span className="ml-auto flex gap-1">
        <Button variant="ghost" size="sm" disabled={closing} onClick={() => onClose({ id: x.id, all: false })}>
          {t("acc.close")}
        </Button>
        <Button variant="ghost" size="sm" disabled={closing} onClick={() => onClose({ id: x.id, all: true })}>
          {t("acc.closeAllPerson")}
        </Button>
      </span>
    </li>
  );
}

import { Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { TeamChip } from "@/components/TeamField";
import { formatDate, timeAgo } from "@/lib/format";
import type { ApiKey } from "./api";
import { useT } from "@/lib/i18n";

/** Una riga della lista token: dati, scadenza e il bottone di revoca. */
export function KeyRow({ k, revoking, onRevoke }: { k: ApiKey; revoking: boolean; onRevoke: (id: number) => void }) {
  const t = useT();
  const expired = k.expires_at != null && new Date(k.expires_at).getTime() < Date.now();
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
      <span className="font-medium">{k.name}</span>
      <code className="text-xs text-muted-foreground">{k.prefix}…</code>
      <span className="text-xs">{k.role}</span>
      {k.per_team ? k.teams.length ? k.teams.map((tm) => <TeamChip key={tm} team={tm} />) : <TeamChip team="" /> : <span className="text-xs text-muted-foreground">{t("acc.allTeams")}</span>}
      <span className={expired ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
        {expired ? t("acc.expired") : t("acc.expires")} {formatDate(k.expires_at)}
      </span>
      <span className="text-xs text-muted-foreground">{k.last_used ? t("acc.used", { ago: timeAgo(k.last_used) }) : t("acc.neverUsed")}</span>
      <Button variant="ghost" size="sm" className="ml-auto" disabled={revoking} onClick={() => onRevoke(k.id)} aria-label={t("acc.revokeAria", { name: k.name })}>
        <Trash2 /> {t("acc.revoke")}
      </Button>
    </li>
  );
}

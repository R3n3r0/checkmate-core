import { Button } from "@/components/ui/button";
import { TeamChip } from "@/components/TeamField";
import { timeAgo } from "@/lib/format";
import type { SsoSession } from "./api";

/** Una riga delle sessioni SSO: identità, team e i bottoni di chiusura. */
export function SessionRow({ x, closing, onClose }: { x: SsoSession; closing: boolean; onClose: (arg: { id: number; all: boolean }) => void }) {
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
      <span className="font-medium">{x.email || x.name || x.subject}</span>
      <span className="text-xs">{x.role}</span>
      {x.teams.map((t) => (
        <TeamChip key={t} team={t} />
      ))}
      <span className="text-xs text-muted-foreground">attiva {timeAgo(x.last_seen)}</span>
      <span className="text-xs text-muted-foreground">{x.revalidated_at ? `ricontrollata ${timeAgo(x.revalidated_at)}` : "dal login"}</span>
      <span className="ml-auto flex gap-1">
        <Button variant="ghost" size="sm" disabled={closing} onClick={() => onClose({ id: x.id, all: false })}>
          Chiudi
        </Button>
        <Button variant="ghost" size="sm" disabled={closing} onClick={() => onClose({ id: x.id, all: true })}>
          Tutte della persona
        </Button>
      </span>
    </li>
  );
}

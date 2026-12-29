// Team di un workflow o di un asset. Chi lavora per team (GET /api/me con
// per_team) sceglie fra i suoi team; chi vede tutto scrive il nome, o lo
// lascia vuoto per una risorsa comune. Il server ricontrolla comunque.

import { Users } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useSession } from "@/hooks/api";
import { cn } from "@/lib/utils";

/** I team della sessione: null se vede tutto (admin, token, demo). */
export function useMyTeams(): string[] | null {
  const s = useSession();
  const me = s.data?.status === "ok" ? s.data.me : undefined;
  return me?.per_team ? (me.teams ?? []) : null;
}

/** Il team come etichetta: «comune» per una risorsa senza team. */
export function TeamChip({ team, className }: { team?: string; className?: string }) {
  return (
    <span
      className={cn("inline-flex items-center gap-1 rounded border px-1.5 text-[11px] text-muted-foreground", className)}
      title={team ? `Team ${team}: lo vedono e lo gestiscono le persone del team` : "Comune: lo vedono tutti, lo modifica un amministratore"}
    >
      <Users className="size-3" /> {team || "comune"}
    </span>
  );
}

/**
 * value undefined: una risorsa nuova senza scelta, che il server mette nel
 * team di default di chi la crea.
 */
export function TeamField({ value, onChange, disabled, className }: { value: string | undefined; onChange: (team: string) => void; disabled?: boolean; className?: string }) {
  const mine = useMyTeams();
  if (mine == null) {
    return (
      <Input
        aria-label="Team"
        className={cn("h-8 w-36 font-mono", className)}
        placeholder="team (vuoto: comune)"
        title="Il team che vede e gestisce la risorsa; vuoto: comune, la vedono tutti"
        value={value ?? ""}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value.trim().toLowerCase())}
      />
    );
  }
  if (mine.length <= 1) return <TeamChip team={value || mine[0]} className={className} />;
  return (
    <Select value={value && mine.includes(value) ? value : undefined} disabled={disabled} onValueChange={onChange}>
      <SelectTrigger className={cn("h-8 w-36", className)} aria-label="Team">
        <SelectValue placeholder="scegli il team" />
      </SelectTrigger>
      <SelectContent>
        {mine.map((t) => (
          <SelectItem key={t} value={t}>
            {t}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

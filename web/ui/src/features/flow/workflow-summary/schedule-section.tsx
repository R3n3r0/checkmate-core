// Sezione "Pianificazione" del riepilogo workflow: elenco dei trigger cron e loro stato.

import { CalendarClock } from "lucide-react";
import { useTriggers } from "@/hooks/api";
import { triggerDetail } from "@/lib/triggers";
import { Section } from "./section";

export function ScheduleSection({ wfId, enabled }: { wfId: number | null; enabled: boolean }) {
  const triggers = useTriggers(wfId);
  const saved = wfId != null;

  return (
    <Section title="Pianificazione">
      {!saved ? (
        <p className="text-muted-foreground">Parte solo a mano.</p>
      ) : !triggers.data ? (
        <p className="text-muted-foreground">{triggers.error ? "Trigger non disponibili." : "Caricamento…"}</p>
      ) : !triggers.data.length ? (
        <p className="text-muted-foreground">Nessun trigger: parte solo a mano.</p>
      ) : (
        <ul className="space-y-1">
          {triggers.data.map((t) => (
            <li key={t.id} className="flex items-center gap-2">
              <CalendarClock className="size-3.5 shrink-0 text-muted-foreground" />
              <code className="min-w-0 flex-1 truncate" title={triggerDetail(t)}>
                {t.cron_expr}
                {t.assets && <span className="text-muted-foreground"> · asset</span>}
              </code>
              <span className="text-muted-foreground">{t.enabled && enabled ? "attivo" : "sospeso"}</span>
            </li>
          ))}
          {!enabled && <li className="text-muted-foreground">Il workflow è disabilitato: i trigger non partono.</li>}
        </ul>
      )}
    </Section>
  );
}

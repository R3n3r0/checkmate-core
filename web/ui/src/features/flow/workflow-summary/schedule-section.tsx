// Sezione "Pianificazione" del riepilogo workflow: elenco dei trigger cron e loro stato.

import { CalendarClock } from "lucide-react";
import { useTriggers } from "@/hooks/api";
import { triggerDetail } from "@/lib/triggers";
import { Section } from "./section";
import { useT } from "@/lib/i18n";

export function ScheduleSection({ wfId, enabled }: { wfId: number | null; enabled: boolean }) {
  const tr = useT();
  const triggers = useTriggers(wfId);
  const saved = wfId != null;

  return (
    <Section title={tr("fs.schedulingTitle")}>
      {!saved ? (
        <p className="text-muted-foreground">{tr("fs.onlyByHand")}</p>
      ) : !triggers.data ? (
        <p className="text-muted-foreground">{triggers.error ? tr("fs.triggersUnavailable") : tr("common.loading")}</p>
      ) : !triggers.data.length ? (
        <p className="text-muted-foreground">{tr("fs.noTrigger")}</p>
      ) : (
        <ul className="space-y-1">
          {triggers.data.map((t) => (
            <li key={t.id} className="flex items-center gap-2">
              <CalendarClock className="size-3.5 shrink-0 text-muted-foreground" />
              <code className="min-w-0 flex-1 truncate" title={triggerDetail(t)}>
                {t.cron_expr}
                {t.assets && <span className="text-muted-foreground">{tr("fs.assetSuffix")}</span>}
              </code>
              <span className="text-muted-foreground">{t.enabled && enabled ? tr("fs.active") : tr("fs.suspended")}</span>
            </li>
          ))}
          {!enabled && <li className="text-muted-foreground">{tr("fs.disabledNoTriggers")}</li>}
        </ul>
      )}
    </Section>
  );
}

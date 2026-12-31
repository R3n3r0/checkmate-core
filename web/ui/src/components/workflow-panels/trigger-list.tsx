// Elenco dei trigger di un workflow, con eliminazione per chi ha i permessi.

import { CalendarClock, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { Trigger } from "@/api/types";
import { triggerDetail } from "@/lib/triggers";
import { tr } from "@/lib/i18n";

export function TriggerList({ triggers, write, onDelete }: { triggers: Trigger[]; write: boolean; onDelete: (id: number) => void }) {
  return (
    <ul className="divide-y rounded-lg border">
      {triggers.map((t) => {
        const detail = triggerDetail(t);
        return (
          <li key={t.id} className="flex items-center gap-3 px-3 py-2">
            <CalendarClock className="size-4 shrink-0 text-muted-foreground" />
            <div className="min-w-0 flex-1">
              <code className="text-sm">{t.cron_expr}</code>
              {detail && (
                <div className="truncate font-mono text-[11px] text-muted-foreground" title={detail}>
                  {detail}
                </div>
              )}
            </div>
            <span className="text-xs text-muted-foreground">#{t.id} · {t.enabled ? tr("wf.active") : tr("wf.suspended")}</span>
            {write && (
              <Button variant="ghost" size="icon" className="size-8 text-muted-foreground hover:text-sev-critical" onClick={() => onDelete(t.id)} aria-label={tr("wf.deleteTrigger")}>
                <Trash2 />
              </Button>
            )}
          </li>
        );
      })}
    </ul>
  );
}

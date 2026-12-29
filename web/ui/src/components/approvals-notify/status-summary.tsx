// Riquadro di sintesi in cima al form: stato corrente della notifica
// (attiva/spenta, canale, eventi) e ultima modifica, letti dalla config
// salvata sul server.

import type { ApprovalsNotifySettings } from "@/api/types";
import { formatDate } from "@/lib/format";

export function StatusSummary({ data }: { data: ApprovalsNotifySettings }) {
  return (
    <div className="rounded-md border px-3 py-2 text-xs">
      <div>
        Stato: <b>{data.config.enabled ? "attiva" : "spenta"}</b>
        {data.config.enabled && (
          <>
            {" "}
            · canale <span className="font-mono">{data.config.channel}</span> · su apertura {data.config.on_open ? "sì" : "no"} · promemoria{" "}
            {data.config.reminder ? `sì (${data.config.reminder_before_minutes ?? 60} min)` : "no"}
          </>
        )}
      </div>
      {data.updated_at && (
        <div className="mt-1 text-muted-foreground">
          Ultima modifica {formatDate(data.updated_at)}
          {data.updated_by ? ` da ${data.updated_by}` : ""}
        </div>
      )}
    </div>
  );
}

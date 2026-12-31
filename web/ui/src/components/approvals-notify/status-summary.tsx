// Riquadro di sintesi in cima al form: stato corrente della notifica
// (attiva/spenta, canale, eventi) e ultima modifica, letti dalla config
// salvata sul server.

import type { ApprovalsNotifySettings } from "@/api/types";
import { formatDate } from "@/lib/format";
import { useT } from "@/lib/i18n";

export function StatusSummary({ data }: { data: ApprovalsNotifySettings }) {
  const t = useT();
  return (
    <div className="rounded-md border px-3 py-2 text-xs">
      <div>
        {t("an.status")} <b>{data.config.enabled ? t("an.active") : t("an.off")}</b>
        {data.config.enabled && (
          <>
            {" "}
            · {t("an.channelWord")} <span className="font-mono">{data.config.channel}</span> · {t("an.onOpenWord")} {data.config.on_open ? t("an.yes") : t("an.no")} · {t("an.reminderWord")}{" "}
            {data.config.reminder ? t("an.reminderYes", { n: data.config.reminder_before_minutes ?? 60 }) : t("an.no")}
          </>
        )}
      </div>
      {data.updated_at && (
        <div className="mt-1 text-muted-foreground">
          {t("an.lastMod", { date: formatDate(data.updated_at) })}
          {data.updated_by ? t("an.by", { by: data.updated_by }) : ""}
        </div>
      )}
    </div>
  );
}

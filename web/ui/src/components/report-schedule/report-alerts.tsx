import { Alert, AlertDescription } from "@/components/ui/alert";
import { useT } from "@/lib/i18n";

/** Gli avvisi in cima al form: plugin mancanti, allegati non supportati, filtri ignorati. */
export function ReportAlerts({
  pluginsLoaded,
  notify,
  hasReport,
  notifyAttachment,
  ignored,
}: {
  pluginsLoaded: boolean;
  notify: boolean;
  hasReport: boolean;
  notifyAttachment: boolean;
  ignored: string[];
}) {
  const t = useT();
  return (
    <>
      {pluginsLoaded && (!notify || !hasReport) && (
        <Alert variant="destructive">
          <AlertDescription>
            {!hasReport ? t("rep.noReportNode") : t("rep.notifyMissing")}
          </AlertDescription>
        </Alert>
      )}
      {notify && !notifyAttachment && (
        <Alert>
          <AlertDescription>{t("rep.noAttachment")}</AlertDescription>
        </Alert>
      )}
      {ignored.length > 0 && (
        <Alert>
          <AlertDescription>{t("rep.ignoredFilters", { list: ignored.join(", ") })}</AlertDescription>
        </Alert>
      )}
    </>
  );
}

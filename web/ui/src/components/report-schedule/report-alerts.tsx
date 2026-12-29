import { Alert, AlertDescription } from "@/components/ui/alert";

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
  return (
    <>
      {pluginsLoaded && (!notify || !hasReport) && (
        <Alert variant="destructive">
          <AlertDescription>
            {!hasReport ? "Il nodo findings-report non è disponibile su questo server." : "Il plugin notify non è installato: serve per l'invio dell'email."}
          </AlertDescription>
        </Alert>
      )}
      {notify && !notifyAttachment && (
        <Alert>
          <AlertDescription>La versione installata di notify non accetta allegati: l'email porterà solo il riepilogo.</AlertDescription>
        </Alert>
      )}
      {ignored.length > 0 && (
        <Alert>
          <AlertDescription>Filtri non riportati nel report: {ignored.join(", ")}.</AlertDescription>
        </Alert>
      )}
    </>
  );
}

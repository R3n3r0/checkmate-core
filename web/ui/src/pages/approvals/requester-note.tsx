import { requesterOf } from "@/lib/approvals";
import { useT } from "@/lib/i18n";

/**
 * Chi non decide la richiesta della policy: chi ha lanciato il run o i run
 * che riprende, chi ha creato il trigger o il token API che l'ha lanciato.
 * Un trigger creato prima che lo si salvasse ha un richiedente ignoto: la
 * può decidere anche chi l'ha creato.
 */
export function RequesterNote({ requestedBy }: { requestedBy?: string }) {
  const t = useT();
  const r = requesterOf(requestedBy);
  if (!r) return null;
  return (
    <>
      {r.names.length > 0 && t("apr.reqWhoResponds", { names: r.names.join(", ") })}
      {r.unknown && t("apr.reqUnknown")}
    </>
  );
}

import { requesterOf } from "@/lib/approvals";

/**
 * Chi non decide la richiesta della policy: chi ha lanciato il run o i run
 * che riprende, chi ha creato il trigger o il token API che l'ha lanciato.
 * Un trigger creato prima che lo si salvasse ha un richiedente ignoto: la
 * può decidere anche chi l'ha creato.
 */
export function RequesterNote({ requestedBy }: { requestedBy?: string }) {
  const r = requesterOf(requestedBy);
  if (!r) return null;
  return (
    <>
      {r.names.length > 0 && (
        <> Chi risponde del run (chi l'ha lanciato o ripreso, o ha creato il trigger o il token API che l'ha lanciato: {r.names.join(", ")}) non la può decidere.</>
      )}
      {r.unknown && (
        <> Richiedente ignoto: il run viene da un trigger creato prima che si salvasse chi lo crea, quindi la può decidere anche chi ha creato il trigger.</>
      )}
    </>
  );
}

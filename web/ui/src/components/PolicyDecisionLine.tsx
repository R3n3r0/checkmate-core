// La decisione della policy su un nodo o su una chiamata dell'agente, come
// si legge nel dettaglio del run e nella traccia: esito, regola e motivo, e
// per un'approvazione chiesta dalla policy lo stato della richiesta, con il
// link alla pagina Approvazioni.
// "avrebbe negato" (consenti con solo_registra) è in ambra, distinto dal
// consenti e dal nega in rosso.

import { Link } from "react-router";
import type { PolicyDecision } from "@/api/types";
import { approvalText, decisionView, type DecisionTone } from "@/lib/policy";
import { cn } from "@/lib/utils";

const TONE: Record<DecisionTone, string> = {
  consenti: "text-muted-foreground",
  nega: "text-sev-critical",
  "avrebbe-negato": "text-sev-medium",
  approvazione: "text-sev-medium",
};

export function PolicyDecisionLine({ d }: { d: PolicyDecision }) {
  const v = decisionView(d);
  return (
    <p className={cn("text-xs", TONE[v.tone])} title={d.motivo}>
      Policy: <span className="font-medium">{v.label}</span>
      {d.regola && (
        <>
          {" "}
          (<span className="font-mono">{d.regola}</span>)
        </>
      )}
      {v.showMotivo && d.motivo && <> {d.motivo}</>}
      {d.approvazione && (
        <>
          {" · "}
          <Link className="text-primary hover:underline" to={`/approvals?id=${d.approvazione.id}`} title="Apri la richiesta nella pagina Approvazioni">
            {approvalText(d)}
          </Link>
        </>
      )}
      {d.netguard && (
        <span
          className="ml-1"
          title={d.netguard === "applica" ? "netguard ha rifiutato le connessioni verso host fuori dagli ambiti" : "netguard ha scritto nel log le connessioni verso host fuori dagli ambiti, senza fermarle"}
        >
          · connessioni: {d.netguard === "applica" ? "negli ambiti" : "registrate"}
        </span>
      )}
    </p>
  );
}

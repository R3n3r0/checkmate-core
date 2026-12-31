// Il livello di intrusività come tag numerico (L0/L1/L2) con la sua leggenda,
// riusati in tutta la console (form dell'ingaggio, scheda, dialogo di lancio).
// È solo presentazione: i valori restano le stringhe di services/policy
// ("passivo"/"attivo-non-distruttivo"/"distruttivo"); vedi lib/engagements.

import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { SCALA_INTRUSIVITA, livelloLabel, livelloNum, livelloTag } from "@/lib/engagements";
import { useT } from "@/lib/i18n";

/** Il tag numerico del livello ("L1"), con l'etichetta estesa nel tooltip. */
export function IntrusivityBadge({ livello, className }: { livello: string; className?: string }) {
  return (
    <Badge variant="outline" className={cn("font-mono", className)} title={livelloLabel(livello)}>
      {livelloTag(livello)}
    </Badge>
  );
}

/**
 * La leggenda della scala. Con `soglia`, i livelli che la superano sono
 * evidenziati: un nodo a quel livello richiederebbe un'approvazione.
 */
export function IntrusivityLegend({ soglia, className }: { soglia?: string; className?: string }) {
  const t = useT();
  const nSoglia = soglia != null ? livelloNum(soglia) : undefined;
  return (
    <ul className={cn("space-y-1 text-[11px]", className)}>
      {SCALA_INTRUSIVITA.map((l) => {
        const sopra = nSoglia != null && l.n > nSoglia;
        return (
          <li key={l.value} className="flex gap-2">
            <Badge variant="outline" className={cn("h-4 shrink-0 font-mono", sopra && "border-amber-500/50 text-amber-600 dark:text-amber-500")}>
              L{l.n}
            </Badge>
            <span className={cn("text-muted-foreground", sopra && "text-amber-600 dark:text-amber-500")}>
              <span className="font-medium text-foreground">{t(l.labelKey)}</span>
              {!l.selezionabile && t("eng.notSelectable")}
              {sopra && t("eng.willApprove")} — {t(l.helpKey)}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

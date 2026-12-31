// Badge della riga di testa del nodo: ingresso obbligatorio scollegato,
// esito della policy, "nessun ingresso", parametri ricevuti dal nodo
// Parametri e, a destra, l'esito dell'ultimo run con la sua durata.

import type { LucideIcon } from "lucide-react";
import { AlertTriangle, CircleDashed, ShieldAlert, ShieldBan } from "lucide-react";
import type { PluginNodeData } from "../convert";
import { blockedTitle, decisionTone } from "@/lib/policy";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export interface StatusInfo {
  Icon: LucideIcon;
  labelKey: string;
  cls: string;
}

export function NodeBadges({
  missing,
  policy,
  noInput,
  paramRefs,
  st,
  dur,
  error,
}: {
  missing: string[];
  policy?: PluginNodeData["policy"];
  noInput?: boolean;
  paramRefs?: string[];
  st?: StatusInfo;
  dur: string;
  error?: string;
}) {
  const t = useT();
  return (
    <>
      {missing.length > 0 && (
        <span title={t("fnode.inputUnlinkedTitle", { list: missing.join(", ") })} className="shrink-0">
          <AlertTriangle className="size-3 text-sev-medium" aria-label={t("fnode.inputUnlinkedAria")} />
        </span>
      )}
      {policy && (
        <span title={blockedTitle(policy)} className="shrink-0">
          {decisionTone(policy) === "nega" ? (
            <ShieldBan className="size-3 text-sev-critical" aria-label={t("fnode.policyDenyAria")} />
          ) : decisionTone(policy) === "avrebbe-negato" ? (
            <ShieldAlert className="size-3 text-sev-medium" aria-label={t("fnode.policyEnforceAria")} />
          ) : (
            <ShieldBan className="size-3 text-sev-medium" aria-label={t("fnode.policyAskAria")} />
          )}
        </span>
      )}
      {noInput && (
        <span title={t("fnode.noInputTitle")} className="shrink-0">
          <CircleDashed className="size-3 text-muted-foreground/70" aria-label={t("fnode.noInputAria")} />
        </span>
      )}
      {paramRefs?.length ? (
        <span className="max-w-28 shrink-0 truncate rounded bg-primary/10 px-1 font-mono text-[10px] text-primary" title={t("fnode.fromParamsTitle", { list: paramRefs.join(", ") })}>
          {paramRefs.map((r) => `{${r}}`).join(" ")}
        </span>
      ) : null}
      {st && (
        <span className={cn("ml-auto inline-flex shrink-0 items-center gap-1", st.cls)} title={`${t(st.labelKey)}${dur ? t("fnode.inDur", { dur }) : ""}${error ? `\n${error}` : ""}`}>
          {dur && <span className="font-mono text-[10px] text-muted-foreground">{dur}</span>}
          <st.Icon className="size-3.5" aria-label={t(st.labelKey)} />
        </span>
      )}
    </>
  );
}

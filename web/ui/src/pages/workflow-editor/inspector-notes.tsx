// Note dell'ispettore: il modello scelto per il nodo agente e la previsione
// della policy sul nodo.

import { Link } from "react-router";
import { Bot, ShieldAlert, ShieldBan } from "lucide-react";
import { useLlmSettings } from "@/hooks/api";
import { agentModelInfo, SOURCE_KEY } from "@/features/agent/llm";
import { decisionTone, type NodePolicyPreview } from "@/lib/policy";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

/** Quale modello userà il nodo agente: override del nodo o impostazioni del server. */
export function AgentModelNote({ config }: { config: Record<string, unknown> }) {
  const t = useT();
  const q = useLlmSettings();
  if (!q.data) return null;
  const info = agentModelInfo(config, q.data);
  return (
    <div className={`rounded-md border p-2 text-xs ${info.problem ? "border-sev-medium/40 bg-sev-medium/10" : ""}`}>
      <div className="flex items-center gap-1.5">
        <Bot className="size-3.5 shrink-0 text-muted-foreground" />
        <span>
          {t("ins.modelPrefix")} <b className="font-mono">{info.model}</b>
          <span className="text-muted-foreground"> ({info.origin === "nodo" ? t("ins.originNode") : t("ins.originSettings")})</span>
        </span>
      </div>
      {info.endpoint && (
        <div className="mt-0.5 text-muted-foreground">
          {t("ins.endpointPre")}<span className="font-mono">{info.endpoint}</span>{t("ins.endpointFrom", { source: t(SOURCE_KEY[info.source]) })}
        </div>
      )}
      {info.problem && <div className="mt-1 text-sev-medium">{info.problem}</div>}
      <div className="mt-1 text-muted-foreground">
        {t("ins.settingsChangePre")}
        <Link to="/settings" className="text-primary hover:underline">
          {t("nav.settings")}
        </Link>
        .
      </div>
    </div>
  );
}

/**
 * La previsione della policy sul nodo nell'ispettore: in rosso se lo
 * negherebbe, in ambra se in "solo registra" partirebbe ma in "applica" no
 * (o se chiederebbe un'approvazione).
 */
export function PolicyPreviewNote({ d }: { d: Pick<NodePolicyPreview, "esito" | "regola" | "motivo" | "solo_registra"> }) {
  const t = useT();
  const tone = decisionTone(d);
  const amber = tone !== "nega";
  const Icon = tone === "avrebbe-negato" ? ShieldAlert : ShieldBan;
  const head =
    tone === "avrebbe-negato" ? t("ins.policyWouldDenyRecord") : tone === "approvazione" ? t("ins.policyWouldAsk") : t("ins.policyWouldDeny");
  return (
    <div className={cn("flex gap-2 rounded-md border p-2 text-xs", amber ? "border-sev-medium/40 bg-sev-medium/10" : "border-sev-critical/40 bg-sev-critical/10")}>
      <Icon className={cn("size-4 shrink-0", amber ? "text-sev-medium" : "text-sev-critical")} />
      <span className="min-w-0 space-y-1">
        <span className="block">
          <b>{head}</b>{t("ins.inManualLaunch")}
          {d.regola && (
            <>
              {t("ins.ruleComma")}<code className="font-mono">{d.regola}</code>
            </>
          )}
          {t("ins.validForSaved")}
        </span>
        {d.motivo && <span className="block break-words text-muted-foreground">{d.motivo}</span>}
      </span>
    </div>
  );
}

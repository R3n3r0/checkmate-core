// Note dell'ispettore: il modello scelto per il nodo agente e la previsione
// della policy sul nodo.

import { Link } from "react-router";
import { Bot, ShieldAlert, ShieldBan } from "lucide-react";
import { useLlmSettings } from "@/hooks/api";
import { agentModelInfo, SOURCE_LABEL } from "@/features/agent/llm";
import { decisionTone, type NodePolicyPreview } from "@/lib/policy";
import { cn } from "@/lib/utils";

/** Quale modello userà il nodo agente: override del nodo o impostazioni del server. */
export function AgentModelNote({ config }: { config: Record<string, unknown> }) {
  const q = useLlmSettings();
  if (!q.data) return null;
  const info = agentModelInfo(config, q.data);
  return (
    <div className={`rounded-md border p-2 text-xs ${info.problem ? "border-sev-medium/40 bg-sev-medium/10" : ""}`}>
      <div className="flex items-center gap-1.5">
        <Bot className="size-3.5 shrink-0 text-muted-foreground" />
        <span>
          Modello: <b className="font-mono">{info.model}</b>
          <span className="text-muted-foreground"> ({info.origin === "nodo" ? "scelto in questo nodo" : "dalle impostazioni"})</span>
        </span>
      </div>
      {info.endpoint && (
        <div className="mt-0.5 text-muted-foreground">
          Endpoint <span className="font-mono">{info.endpoint}</span>, da {SOURCE_LABEL[info.source]}.
        </div>
      )}
      {info.problem && <div className="mt-1 text-sev-medium">{info.problem}</div>}
      <div className="mt-1 text-muted-foreground">
        Endpoint e chiave si cambiano in{" "}
        <Link to="/settings" className="text-primary hover:underline">
          Impostazioni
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
  const tone = decisionTone(d);
  const amber = tone !== "nega";
  const Icon = tone === "avrebbe-negato" ? ShieldAlert : ShieldBan;
  const head =
    tone === "avrebbe-negato" ? "In «solo registra» parte, ma in «applica» la policy lo negherebbe" : tone === "approvazione" ? "La policy chiederebbe un'approvazione" : "La policy negherebbe questo nodo";
  return (
    <div className={cn("flex gap-2 rounded-md border p-2 text-xs", amber ? "border-sev-medium/40 bg-sev-medium/10" : "border-sev-critical/40 bg-sev-critical/10")}>
      <Icon className={cn("size-4 shrink-0", amber ? "text-sev-medium" : "text-sev-critical")} />
      <span className="min-w-0 space-y-1">
        <span className="block">
          <b>{head}</b> in un lancio manuale
          {d.regola && (
            <>
              , regola <code className="font-mono">{d.regola}</code>
            </>
          )}
          . Vale per il workflow salvato.
        </span>
        {d.motivo && <span className="block break-words text-muted-foreground">{d.motivo}</span>}
      </span>
    </div>
  );
}

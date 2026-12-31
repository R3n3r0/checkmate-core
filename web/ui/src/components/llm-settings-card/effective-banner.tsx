import type { LlmSettings } from "@/api/types";
import { formatDate } from "@/lib/format";
import { SOURCE_KEY } from "@/features/agent/llm";
import { useT } from "@/lib/i18n";

// Riquadro di stato: configurazione LLM effettivamente in uso dal nodo agent.
export function EffectiveBanner({ data }: { data: LlmSettings }) {
  const t = useT();
  const eff = data.effective;
  return (
    <div className="rounded-md border px-3 py-2 text-xs">
      <div>
        {t("llm.inUse")} <b>{t(SOURCE_KEY[eff.source])}</b>
        {eff.source !== "none" && (
          <>
            {" "}
            · <span className="font-mono">{eff.base_url}</span> · {t("llm.modelWord")} <span className="font-mono">{eff.model}</span> · {t("llm.apiKey").toLowerCase()} {eff.api_key_set ? t("llm.keyPresent") : t("llm.keyAbsent")}
          </>
        )}
      </div>
      {eff.error && <div className="mt-1 text-sev-critical">{eff.error}</div>}
      {data.updated_at && (
        <div className="mt-1 text-muted-foreground">
          {t("llm.lastMod", { date: formatDate(data.updated_at) })}
          {data.updated_by ? t("sla.by", { by: data.updated_by }) : ""}
        </div>
      )}
    </div>
  );
}

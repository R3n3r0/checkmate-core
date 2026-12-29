import type { LlmSettings } from "@/api/types";
import { formatDate } from "@/lib/format";
import { SOURCE_LABEL } from "@/features/agent/llm";

// Riquadro di stato: configurazione LLM effettivamente in uso dal nodo agent.
export function EffectiveBanner({ data }: { data: LlmSettings }) {
  const eff = data.effective;
  return (
    <div className="rounded-md border px-3 py-2 text-xs">
      <div>
        In uso: <b>{SOURCE_LABEL[eff.source]}</b>
        {eff.source !== "none" && (
          <>
            {" "}
            · <span className="font-mono">{eff.base_url}</span> · modello <span className="font-mono">{eff.model}</span> · chiave {eff.api_key_set ? "presente" : "assente"}
          </>
        )}
      </div>
      {eff.error && <div className="mt-1 text-sev-critical">{eff.error}</div>}
      {data.updated_at && (
        <div className="mt-1 text-muted-foreground">
          Ultima modifica {formatDate(data.updated_at)}
          {data.updated_by ? ` da ${data.updated_by}` : ""}
        </div>
      )}
    </div>
  );
}

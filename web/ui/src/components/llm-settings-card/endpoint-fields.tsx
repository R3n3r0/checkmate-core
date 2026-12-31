import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { LlmSettings } from "@/api/types";
import { useT } from "@/lib/i18n";

type Props = {
  data: LlmSettings;
  baseUrl: string;
  setBaseUrl: (v: string) => void;
  model: string;
  setModel: (v: string) => void;
  canEdit: boolean;
};

// Campi Base URL e Modello dell'endpoint LLM.
export function EndpointFields({ data, baseUrl, setBaseUrl, model, setModel, canEdit }: Props) {
  const t = useT();
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div className="space-y-1.5">
        <Label htmlFor="llm-base">{t("llm.baseUrl")}</Label>
        <Input
          id="llm-base"
          value={baseUrl}
          onChange={(e) => setBaseUrl(e.target.value)}
          placeholder={data.default_base_url}
          disabled={!canEdit}
          autoComplete="off"
          className="font-mono"
        />
        <p className="text-[11px] text-muted-foreground">{t("llm.baseUrlHint", { d: data.default_base_url })}</p>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="llm-model">{t("llm.modelLabel")}</Label>
        <Input id="llm-model" value={model} onChange={(e) => setModel(e.target.value)} placeholder={data.default_model} disabled={!canEdit} autoComplete="off" className="font-mono" />
        <p className="text-[11px] text-muted-foreground">{t("llm.modelHint", { d: data.default_model })}</p>
      </div>
    </div>
  );
}

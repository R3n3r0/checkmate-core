import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { LlmSettings } from "@/api/types";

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
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div className="space-y-1.5">
        <Label htmlFor="llm-base">Base URL</Label>
        <Input
          id="llm-base"
          value={baseUrl}
          onChange={(e) => setBaseUrl(e.target.value)}
          placeholder={data.default_base_url}
          disabled={!canEdit}
          autoComplete="off"
          className="font-mono"
        />
        <p className="text-[11px] text-muted-foreground">Vuoto = {data.default_base_url} se c'è una chiave, altrimenti le variabili d'ambiente. https, oppure http solo verso un endpoint locale.</p>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="llm-model">Modello</Label>
        <Input id="llm-model" value={model} onChange={(e) => setModel(e.target.value)} placeholder={data.default_model} disabled={!canEdit} autoComplete="off" className="font-mono" />
        <p className="text-[11px] text-muted-foreground">Vuoto = {data.default_model}. Un nodo può indicarne un altro nella sua config.</p>
      </div>
    </div>
  );
}

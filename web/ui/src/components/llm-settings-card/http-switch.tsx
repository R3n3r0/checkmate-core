import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

type Props = {
  allowHttp: boolean;
  setAllowHttp: (v: boolean) => void;
  canEdit: boolean;
  isHttp: boolean;
};

// Interruttore per consentire http verso un endpoint locale senza TLS.
export function HttpSwitch({ allowHttp, setAllowHttp, canEdit, isHttp }: Props) {
  return (
    <div className="flex items-start gap-3">
      <Switch id="llm-http" checked={allowHttp} onCheckedChange={setAllowHttp} disabled={!canEdit} />
      <div className="space-y-1">
        <Label htmlFor="llm-http">Consenti http per un endpoint locale</Label>
        <p className="text-[11px] text-muted-foreground">
          Per Ollama, vLLM o LM Studio senza TLS: l'endpoint deve essere su loopback o su una rete privata, anche dopo la risoluzione DNS.
          {isHttp && !allowHttp && <span className="text-sev-medium"> Il base URL è in http: senza questa opzione verrà rifiutato.</span>}
        </p>
      </div>
    </div>
  );
}

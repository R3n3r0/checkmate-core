import { KeyRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { LlmSettings } from "@/api/types";
import { keyLabel } from "@/features/agent/llm";

export type KeyMode = "keep" | "replace" | "clear";

type Props = {
  data: LlmSettings;
  keyMode: KeyMode;
  setKeyMode: (m: KeyMode) => void;
  newKey: string;
  setNewKey: (v: string) => void;
  canEdit: boolean;
};

// Gestione della chiave API: mantieni / sostituisci / rimuovi.
export function ApiKeyField({ data, keyMode, setKeyMode, newKey, setNewKey, canEdit }: Props) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor="llm-key">Chiave API</Label>
      {data.api_key_set && keyMode === "keep" ? (
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 font-mono text-sm">
            <KeyRound className="size-3.5 text-muted-foreground" /> {keyLabel(data)}
          </span>
          {canEdit && (
            <>
              <Button type="button" variant="outline" size="sm" onClick={() => setKeyMode("replace")}>
                Sostituisci
              </Button>
              <Button type="button" variant="outline" size="sm" className="text-sev-critical hover:text-sev-critical" onClick={() => setKeyMode("clear")}>
                Rimuovi
              </Button>
            </>
          )}
        </div>
      ) : keyMode === "clear" ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-sev-critical">La chiave verrà rimossa al salvataggio.</span>
          <Button type="button" variant="outline" size="sm" onClick={() => setKeyMode("keep")}>
            Annulla
          </Button>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Input
            id="llm-key"
            type="password"
            value={newKey}
            onChange={(e) => setNewKey(e.target.value)}
            placeholder={canEdit ? "sk-… (vuota per un endpoint locale senza chiave)" : "non impostata"}
            disabled={!canEdit}
            autoComplete="new-password"
            className="max-w-md flex-1 font-mono"
          />
          {data.api_key_set && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setKeyMode("keep");
                setNewKey("");
              }}
            >
              Annulla
            </Button>
          )}
        </div>
      )}
      <p className="text-[11px] text-muted-foreground">
        Salvata cifrata (AES-256-GCM) con {data.secret_key_source === "env" ? "CHECKMATE_SECRET_KEY" : "la chiave di secret.key nella directory dei dati"}; non viene mai rimandata alla console.
      </p>
    </div>
  );
}

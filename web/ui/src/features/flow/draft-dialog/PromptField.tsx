// Il campo «Cosa deve fare» della finestra di bozza: etichetta, area di testo
// con scorciatoia Cmd/Ctrl+Invio, chip di esempio e la nota sui segreti.

import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { MAX_PROMPT } from "../draft";

const ESEMPI = [
  "Ogni lunedì alle 8 trova i sottodomini di acme.it, scansiona le porte e avvisami su Slack con il webhook in SLACK_WEBHOOK",
  "Ogni trimestre il pacchetto di evidenze NIS2 degli ultimi 90 giorni via email a ciso@acme.it",
  "Scansiona 10.0.0.0/24 con nmap e apri un ticket Jira per i finding critical",
];

export function PromptField({
  prompt,
  onPrompt,
  busy,
  onGenerate,
}: {
  prompt: string;
  onPrompt: (v: string) => void;
  busy: boolean;
  onGenerate: () => void;
}) {
  return (
    <div className="space-y-2">
      <Label htmlFor="nl-prompt">Cosa deve fare</Label>
      <Textarea
        id="nl-prompt"
        value={prompt}
        maxLength={MAX_PROMPT + 100}
        rows={4}
        placeholder={ESEMPI[0]}
        onChange={(e) => onPrompt(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) onGenerate();
        }}
        disabled={busy}
      />
      <div className="flex flex-wrap gap-1.5">
        {ESEMPI.map((x) => (
          <button
            key={x}
            type="button"
            className="rounded-full border px-2 py-0.5 text-left text-[11px] text-muted-foreground hover:bg-muted"
            onClick={() => onPrompt(x)}
            disabled={busy}
          >
            {x.length > 60 ? `${x.slice(0, 58)}…` : x}
          </button>
        ))}
      </div>
      <p className="text-xs text-muted-foreground">
        Scrivi bersagli e destinatari per esteso: il modello non li inventa. I segreti si indicano solo con il nome della variabile d'ambiente.
      </p>
    </div>
  );
}

// Il campo «Cosa deve fare» della finestra di bozza: etichetta, area di testo
// con scorciatoia Cmd/Ctrl+Invio, chip di esempio e la nota sui segreti.

import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { MAX_PROMPT } from "../draft";
import { useT } from "@/lib/i18n";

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
  const t = useT();
  const ESEMPI = [t("dd.ex1"), t("dd.ex2"), t("dd.ex3")];
  return (
    <div className="space-y-2">
      <Label htmlFor="nl-prompt">{t("dd.whatToDo")}</Label>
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
        {t("dd.secretsNote")}
      </p>
    </div>
  );
}

// Anteprima della bozza generata: intestazione con esito della validazione,
// note del modello (testo non fidato), nodi e collegamenti, trigger cron ed
// eventuali errori/avvisi del validatore.

import { AlertTriangle, CalendarClock, CheckCircle2, Copy } from "lucide-react";
import type { Plugin, WorkflowDraft } from "@/api/types";
import { arr } from "@/api/normalize";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { draftEdgeLines, draftNodeLines } from "../draft";

export function DraftPreview({
  draft,
  plugins,
  confirmReplace,
  onCopyCron,
}: {
  draft: WorkflowDraft;
  plugins: Plugin[];
  confirmReplace: boolean;
  onCopyCron: () => void;
}) {
  const errors = arr(draft.errors);
  const warnings = arr(draft.warnings);
  return (
    <div className="space-y-3 rounded-md border p-3 text-sm" data-testid="draft-preview">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="font-medium">{draft.name}</div>
          <div className="text-xs text-muted-foreground">
            {draft.model && <>Modello {draft.model}</>}
            {draft.rounds > 1 && <> · {draft.rounds - 1} round di correzione</>}
          </div>
        </div>
        {draft.valid ? (
          <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
            <CheckCircle2 className="size-3.5" /> Verificata
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 text-xs text-sev-critical">
            <AlertTriangle className="size-3.5" /> Da correggere
          </span>
        )}
      </div>
      {/* Testo del modello: non fidato, mostrato come testo semplice. */}
      {draft.notes && <p className="whitespace-pre-line text-muted-foreground">{draft.notes}</p>}
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <div className="mb-1 text-xs font-medium">Nodi ({arr(draft.nodes).length})</div>
          <ul className="space-y-0.5 font-mono text-[11px]">
            {draftNodeLines(draft, plugins).map((l, i) => (
              <li key={i}>{l}</li>
            ))}
          </ul>
        </div>
        <div>
          <div className="mb-1 text-xs font-medium">Collegamenti ({arr(draft.edges).length})</div>
          <ul className="space-y-0.5 font-mono text-[11px]">
            {draftEdgeLines(draft).map((l, i) => (
              <li key={i}>{l}</li>
            ))}
          </ul>
        </div>
      </div>
      {draft.cron && (
        <div className="flex items-center gap-2 text-xs">
          <CalendarClock className="size-3.5 text-muted-foreground" />
          Trigger proposto <code className="rounded bg-muted px-1">{draft.cron}</code>
          <Button variant="ghost" size="icon" className="size-6" onClick={onCopyCron} aria-label="Copia l'espressione cron">
            <Copy className="size-3" />
          </Button>
        </div>
      )}
      {errors.length > 0 && (
        <div className="rounded-md border border-sev-critical/40 bg-sev-critical/10 p-2 text-xs">
          <div className="mb-1 font-medium text-sev-critical">Il validatore ha rifiutato la bozza:</div>
          <ul className="list-disc space-y-0.5 pl-4">
            {errors.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
          <div className="mt-1 text-muted-foreground">Puoi applicarla e correggerla nell'editor, o cambiare la descrizione e rigenerarla.</div>
        </div>
      )}
      {warnings.length > 0 && (
        <ul className="list-disc space-y-0.5 pl-4 text-xs text-muted-foreground">
          {warnings.map((w, i) => (
            <li key={i}>{w}</li>
          ))}
        </ul>
      )}
      {confirmReplace && (
        <Alert>
          <AlertTriangle />
          <AlertDescription>Il canvas non è vuoto: applicando la bozza i nodi attuali vengono sostituiti (finché non salvi, puoi uscire senza salvare). Premi di nuovo «Applica» per confermare.</AlertDescription>
        </Alert>
      )}
    </div>
  );
}

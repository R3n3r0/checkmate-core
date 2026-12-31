// nl-workflow-builder: «Descrivi il workflow». La descrizione va al server
// (POST /api/workflows/draft), che genera la bozza con il modello delle
// impostazioni e la valida. La bozza si guarda qui e si applica al canvas
// solo con un clic: niente viene salvato finché non si salva il flow.

import { useState } from "react";
import { Link } from "react-router";
import { AlertTriangle, Loader2, Sparkles } from "lucide-react";
import { toast } from "sonner";
import * as ep from "@/api/endpoints";
import type { Plugin, WorkflowDraft } from "@/api/types";
import { arr } from "@/api/normalize";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { errorText } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { promptProblem } from "./draft";
import { PromptField } from "./draft-dialog/PromptField";
import { DraftPreview } from "./draft-dialog/DraftPreview";

export function DraftDialog({
  open,
  onOpenChange,
  plugins,
  canvasEmpty,
  onApply,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  plugins: Plugin[];
  canvasEmpty: boolean;
  onApply: (draft: WorkflowDraft) => void;
}) {
  const t = useT();
  const [prompt, setPrompt] = useState("");
  const [busy, setBusy] = useState(false);
  const [draft, setDraft] = useState<WorkflowDraft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmReplace, setConfirmReplace] = useState(false);
  const problem = promptProblem(prompt);

  const generate = async () => {
    if (problem) return;
    setBusy(true);
    setError(null);
    setDraft(null);
    setConfirmReplace(false);
    try {
      setDraft(await ep.draftWorkflow(prompt.trim()));
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(false);
  };

  const apply = () => {
    if (!draft) return;
    if (!canvasEmpty && !confirmReplace) {
      setConfirmReplace(true);
      return;
    }
    onApply(draft);
    onOpenChange(false);
  };

  const copyCron = async () => {
    if (!draft?.cron) return;
    try {
      await navigator.clipboard.writeText(draft.cron);
      toast.success(t("dd.cronCopied"));
    } catch {
      toast.error(t("dd.copyFailed"));
    }
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !busy && onOpenChange(o)}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Sparkles className="size-4" /> {t("dd.title")}
          </DialogTitle>
          <DialogDescription>
            {t("dd.descPre")}
            <Link to="/settings" className="text-primary hover:underline">
              {t("nav.settings")}
            </Link>
            {t("dd.descPost")}
          </DialogDescription>
        </DialogHeader>

        <PromptField prompt={prompt} onPrompt={setPrompt} busy={busy} onGenerate={() => void generate()} />

        {error && (
          <Alert variant="destructive">
            <AlertTriangle />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {draft && <DraftPreview draft={draft} plugins={plugins} confirmReplace={confirmReplace} onCopyCron={() => void copyCron()} />}

        <DialogFooter className="gap-2">
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            {t("dd.close")}
          </Button>
          <Button variant={draft ? "outline" : "default"} onClick={generate} disabled={busy || !!problem} title={problem ?? undefined}>
            {busy ? <Loader2 className="animate-spin" /> : <Sparkles />} {draft ? t("dd.regenerate") : t("dd.generate")}
          </Button>
          {draft && arr(draft.nodes).length > 0 && (
            <Button onClick={apply} disabled={busy}>
              {confirmReplace ? t("dd.replaceCanvas") : t("dd.applyToEditor")}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

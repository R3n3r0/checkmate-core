// I commenti di un finding: elenco e, per chi può scrivere, l'aggiunta.
import { useState } from "react";
import { Loader2, MessageSquare, Send } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { FindingDetail } from "@/api/types";
import { MAX_COMMENT } from "@/lib/triage";
import { formatDate, timeAgo } from "@/lib/format";

export function Comments({ f, canWrite, why }: { f: FindingDetail; canWrite: boolean; why?: string }) {
  const [text, setText] = useState("");
  const add = useApiMutation((t: string) => ep.addFindingComment(f.id, t), { invalidate: ["finding"] });
  const tooLong = [...text].length > MAX_COMMENT;
  return (
    <section className="space-y-3">
      <h3 className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-muted-foreground">
        <MessageSquare className="size-3.5" /> Commenti
      </h3>
      {!f.comments.length ? (
        <p className="text-xs text-muted-foreground">Nessun commento.</p>
      ) : (
        <ul className="space-y-3">
          {f.comments.map((c) => (
            <li key={c.id} className="rounded-md border bg-muted/30 p-2.5">
              <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                <span className="truncate font-medium text-foreground">{c.author || "—"}</span>
                <span title={formatDate(c.created_at)}>{timeAgo(c.created_at)}</span>
              </div>
              <p className="mt-1 text-sm whitespace-pre-wrap break-words">{c.text}</p>
            </li>
          ))}
        </ul>
      )}
      {canWrite ? (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (text.trim() && !tooLong) add.mutate(text, { onSuccess: () => setText("") });
          }}
        >
          <Textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Aggiungi un commento…" aria-label="Nuovo commento" className="min-h-16 text-sm" />
          {tooLong && <p className="text-xs text-destructive">Al massimo {MAX_COMMENT} caratteri.</p>}
          <Button type="submit" size="sm" variant="secondary" disabled={add.isPending || !text.trim() || tooLong}>
            {add.isPending ? <Loader2 className="animate-spin" /> : <Send />} Commenta
          </Button>
        </form>
      ) : (
        <p className="text-xs text-muted-foreground">{why}</p>
      )}
    </section>
  );
}

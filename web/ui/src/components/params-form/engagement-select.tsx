// La scelta dell'ingaggio a cui legare il run, nel dialogo di run. Mostra il
// livello (L0/L1) di ogni ingaggio, la leggenda della soglia e — scelto un
// ingaggio — l'anteprima backend dei nodi che il suo perimetro/soglia
// bloccherebbe o manderebbe in approvazione (GET /workflows/:id/policy).

import { Loader2 } from "lucide-react";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { IntrusivityLegend } from "@/components/IntrusivityLegend";
import { useApiQuery } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import { livelloTag } from "@/lib/engagements";

const NESSUN_INGAGGIO = "__nessuno__";

interface IngaggioScelta {
  id: number;
  nome: string;
  livello: string;
}

/** Riepilogo dei nodi che l'ingaggio scelto fermerebbe, dall'anteprima backend. */
function AnteprimaIngaggio({ wfId, ingaggioId }: { wfId: number; ingaggioId: number }) {
  const q = useApiQuery(["workflow", wfId, "policy", ingaggioId], () => ep.workflowPolicy(wfId, "manuale", ingaggioId), {
    retry: false,
    staleTime: 15_000,
  });
  if (q.isPending) {
    return (
      <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
        <Loader2 className="size-3 animate-spin" /> verifico i nodi contro il perimetro…
      </p>
    );
  }
  const items = q.data?.items ?? [];
  const della = items.filter((i) => i.regola.startsWith("ingaggio:"));
  const negati = della.filter((i) => i.esito === "nega");
  const gated = della.filter((i) => i.esito === "approvazione");
  if (!negati.length && !gated.length) {
    return <p className="text-[11px] text-emerald-600 dark:text-emerald-500">✓ Tutti i nodi rientrano in questo ingaggio.</p>;
  }
  const nomi = (xs: { node_name: string }[]) => xs.map((x) => x.node_name).slice(0, 4).join(", ") + (xs.length > 4 ? `, +${xs.length - 4}` : "");
  return (
    <div className="space-y-0.5 text-[11px] text-amber-600 dark:text-amber-500">
      {negati.length > 0 && <p>⚠ {negati.length} nodo/i fuori perimetro — saranno negati: {nomi(negati)}</p>}
      {gated.length > 0 && <p>⚠ {gated.length} nodo/i oltre soglia o finestra — chiederanno un'approvazione: {nomi(gated)}</p>}
    </div>
  );
}

/** Lega il run a un ingaggio/perimetro attivo (undefined = nessuno). */
export function EngagementSelect({
  value,
  onChange,
  engagements,
  wfId,
}: {
  value: number | undefined;
  onChange: (id: number | undefined) => void;
  engagements: IngaggioScelta[];
  wfId?: number;
}) {
  const scelto = value != null ? engagements.find((e) => e.id === value) : undefined;
  return (
    <div className="space-y-1">
      <Label className="text-xs">Ingaggio (perimetro)</Label>
      <Select value={value == null ? NESSUN_INGAGGIO : String(value)} onValueChange={(v) => onChange(v === NESSUN_INGAGGIO ? undefined : Number(v))}>
        <SelectTrigger className="h-8 w-full" aria-label="Ingaggio a cui legare il run">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={NESSUN_INGAGGIO}>Nessuno</SelectItem>
          {engagements.map((e) => (
            <SelectItem key={e.id} value={String(e.id)}>
              <span className="mr-1.5 font-mono text-[10px] text-muted-foreground">{livelloTag(e.livello)}</span>
              {e.nome}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {scelto ? (
        <div className="space-y-1.5 rounded-md border bg-muted/30 p-2">
          <p className="text-xs text-muted-foreground">
            Soglia: <span className="font-mono">{livelloTag(scelto.livello)}</span>. Il run resta nel perimetro e nelle finestre; un nodo oltre la soglia si ferma in attesa di approvazione.
          </p>
          <IntrusivityLegend soglia={scelto.livello} />
          {wfId != null && <AnteprimaIngaggio wfId={wfId} ingaggioId={scelto.id} />}
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">Legato a un ingaggio, il run rispetta il suo perimetro, le finestre e la soglia d'intrusività (solo ingaggi attivi).</p>
      )}
    </div>
  );
}

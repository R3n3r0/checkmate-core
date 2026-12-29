// Moduli dei parametri di un workflow: i valori per un run o un trigger
// (ParamFields, RunParamsDialog) e le definizioni nell'editor
// (ParamsEditorDialog).

import { useState } from "react";
import { Play, Plus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import type { Criticality, ParamValues, RunAssetsRequest, WorkflowParam } from "@/api/types";
import { parseTags } from "@/lib/assets";
import { newParam, paramDefsError, paramForm, placeholder, readParamForm } from "@/lib/params";
import { ParamFields } from "@/components/params-form/param-fields";
import { AssetScopeFields, RunModeToggle } from "@/components/params-form/asset-scope";
import { EngagementSelect } from "@/components/params-form/engagement-select";
import { defOf, draftOf, ParamDefRow, type DefDraft } from "@/components/params-form/param-def-row";

export { ParamFields };

/**
 * Chiede i valori dei parametri prima di un run. error è il rifiuto del
 * server (400) di un tentativo precedente: il dialogo si riapre con i
 * valori di allora e il messaggio. Con onRunAssets, e almeno un parametro
 * testo, si può scegliere di eseguire sugli asset: un run in background per
 * ogni asset confermato che corrisponde, con l'host nel parametro scelto.
 * engagements, se dato, offre di legare il run a un ingaggio/perimetro
 * attivo (docs/DESIGN-AUDIT-PRODOTTO.md §1.6): onRun lo riporta come secondo
 * argomento (undefined = nessun ingaggio).
 */
export function RunParamsDialog({
  open,
  name,
  defs,
  initial,
  error,
  onCancel,
  onRun,
  onRunAssets,
  initialAssets,
  engagements,
  wfId,
}: {
  open: boolean;
  name: string;
  defs: WorkflowParam[];
  initial?: ParamValues;
  error?: string;
  onCancel: () => void;
  onRun: (values: ParamValues, ingaggioId?: number) => void;
  onRunAssets?: (req: RunAssetsRequest) => void;
  /** Il tentativo sugli asset rifiutato dal server: il dialogo riparte da lì. */
  initialAssets?: RunAssetsRequest;
  /** Ingaggi attivi a cui legare il run (solo su un bersaglio); vuoto = non si mostra. */
  engagements?: { id: number; nome: string; livello: string }[];
  /** Il workflow da lanciare: serve all'anteprima di cosa l'ingaggio bloccherebbe. */
  wfId?: number;
}) {
  const [form, setForm] = useState(() => paramForm(defs, initialAssets ? initialAssets.params : initial));
  const [touched, setTouched] = useState(false);
  const [ingaggioId, setIngaggioId] = useState<number | undefined>(undefined);
  const stringParams = defs.filter((d) => d.type === "string");
  const canAssets = !!onRunAssets && stringParams.length > 0;
  const [mode, setMode] = useState<"one" | "assets">(initialAssets ? "assets" : "one");
  const [assetParam, setAssetParam] = useState(initialAssets?.assets.param ?? stringParams[0]?.name ?? "");
  const [tag, setTag] = useState(initialAssets?.assets.tag ?? "");
  const [crit, setCrit] = useState<Criticality | "">(initialAssets?.assets.criticality ?? "");
  const onAssets = canAssets && mode === "assets";
  const { values, errors } = readParamForm(defs, form, { skip: onAssets ? [assetParam] : [] });
  const tagProblem = onAssets && tag.trim() && parseTags(tag).invalid.length ? "Tag non valido" : null;
  const bad = Object.keys(errors).length > 0 || !!tagProblem;
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onCancel()}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Esegui {name}</DialogTitle>
          <DialogDescription>
            {onAssets
              ? "Un run per ogni asset confermato che corrisponde, in background, con l'host nel parametro scelto. Ogni run conserva i suoi valori nello storico."
              : "I valori valgono solo per questo run, che li conserva nello storico."}
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            setTouched(true);
            if (bad) return;
            if (onAssets) {
              const req: RunAssetsRequest = { assets: { param: assetParam, ...(tag.trim() ? { tag: parseTags(tag).tags[0] } : {}), ...(crit ? { criticality: crit } : {}) } };
              if (Object.keys(values).length) req.params = values;
              onRunAssets!(req);
            } else onRun(values, ingaggioId);
          }}
        >
          {canAssets && <RunModeToggle mode={mode} onChange={setMode} />}
          {onAssets && (
            <AssetScopeFields stringParams={stringParams} assetParam={assetParam} onAssetParam={setAssetParam} tag={tag} onTag={setTag} crit={crit} onCrit={setCrit} tagProblem={tagProblem} />
          )}
          {!onAssets && engagements && engagements.length > 0 && <EngagementSelect value={ingaggioId} onChange={setIngaggioId} engagements={engagements} wfId={wfId} />}
          <ParamFields defs={defs} form={form} skip={onAssets ? [assetParam] : []} errors={touched ? errors : undefined} onChange={(k, v) => setForm((f) => ({ ...f, [k]: v }))} />
          {error && <p className="rounded-md border border-sev-critical/40 bg-sev-critical/10 px-2 py-1.5 text-xs text-sev-critical">{error}</p>}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={onCancel}>
              Annulla
            </Button>
            <Button type="submit" disabled={touched && bad}>
              <Play /> {onAssets ? "Esegui sugli asset" : "Esegui"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** Le definizioni dei parametri del workflow, modificate in un dialogo e salvate con il flow. */
export function ParamsEditorDialog({
  open,
  defs,
  readOnly,
  onOpenChange,
  onSave,
}: {
  open: boolean;
  defs: WorkflowParam[];
  readOnly?: boolean;
  onOpenChange: (o: boolean) => void;
  onSave: (defs: WorkflowParam[]) => void;
}) {
  const [rows, setRows] = useState<DefDraft[]>(() => defs.map(draftOf));
  const set = (i: number, patch: Partial<DefDraft>) => setRows((r) => r.map((x, j) => (j === i ? { ...x, ...patch } : x)));
  const out = rows.map(defOf);
  const error = paramDefsError(out);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Parametri del workflow</DialogTitle>
          <DialogDescription>
            I valori arrivano a ogni run o dal trigger. Nella config di un nodo si usano come <code>{placeholder("nome")}</code>: un campo che è solo il segnaposto prende il valore così
            com'è (una lista resta una lista), dentro un testo più lungo si sostituisce col testo. I finding si separano per bersaglio: segna i parametri che lo identificano, così
            cambiare un'opzione non li sdoppia.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          {!rows.length && <p className="text-xs text-muted-foreground">Nessun parametro: il workflow gira sempre con la config scritta nei nodi.</p>}
          {rows.map((r, i) => (
            <ParamDefRow key={i} row={r} readOnly={readOnly} onChange={(patch) => set(i, patch)} onRemove={() => setRows((x) => x.filter((_, j) => j !== i))} />
          ))}
          {!readOnly && (
            <Button variant="outline" size="sm" onClick={() => setRows((r) => [...r, draftOf(newParam(r.map(defOf)))])}>
              <Plus /> Aggiungi parametro
            </Button>
          )}
        </div>
        <DialogFooter className="items-center">
          {error && <span className="mr-auto text-xs text-sev-critical">{error}</span>}
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {readOnly ? "Chiudi" : "Annulla"}
          </Button>
          {!readOnly && (
            <Button
              disabled={!!error}
              onClick={() => {
                onSave(out);
                onOpenChange(false);
              }}
            >
              Applica
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// Namespace "runparams": i dialoghi dei parametri — valori per un run/trigger
// (RunParamsDialog) e definizioni nell'editor (ParamsEditorDialog).

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "rp.runName": "Run {name}",
    "rp.descAssets": "One run per matching confirmed asset, in the background, with the host in the chosen parameter. Each run keeps its values in the history.",
    "rp.descOne": "The values apply only to this run, which keeps them in the history.",
    "rp.tagInvalid": "Invalid tag",
    "rp.runAssets": "Run on assets",
    "rp.run": "Run",

    "rp.paramsTitle": "Workflow parameters",
    "rp.paramsDescPre": "The values arrive on every run or from the trigger. In a node's config they are used as ",
    "rp.paramsDescPost": ": a field that is only the placeholder takes the value as is (a list stays a list), inside a longer text it is substituted into the text. Findings are separated by target: mark the parameters that identify it, so changing an option does not split them.",
    "rp.noParams": "No parameters: the workflow always runs with the config written in the nodes.",
    "rp.addParam": "Add parameter",
    "rp.close": "Close",
    "rp.apply": "Apply",
  },
  it: {
    "rp.runName": "Esegui {name}",
    "rp.descAssets": "Un run per ogni asset confermato che corrisponde, in background, con l'host nel parametro scelto. Ogni run conserva i suoi valori nello storico.",
    "rp.descOne": "I valori valgono solo per questo run, che li conserva nello storico.",
    "rp.tagInvalid": "Tag non valido",
    "rp.runAssets": "Esegui sugli asset",
    "rp.run": "Esegui",

    "rp.paramsTitle": "Parametri del workflow",
    "rp.paramsDescPre": "I valori arrivano a ogni run o dal trigger. Nella config di un nodo si usano come ",
    "rp.paramsDescPost": ": un campo che è solo il segnaposto prende il valore così com'è (una lista resta una lista), dentro un testo più lungo si sostituisce col testo. I finding si separano per bersaglio: segna i parametri che lo identificano, così cambiare un'opzione non li sdoppia.",
    "rp.noParams": "Nessun parametro: il workflow gira sempre con la config scritta nei nodi.",
    "rp.addParam": "Aggiungi parametro",
    "rp.close": "Chiudi",
    "rp.apply": "Applica",
  },
};

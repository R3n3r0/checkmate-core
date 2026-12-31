// Namespace "flow-rev": il pannello delle versioni salvate di un workflow.

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "rev.restored": "Restored version: {name}",
    "rev.title": "Versions",
    "rev.subtitle": "Every save creates a version. Restoring one creates a new identical one: the others remain.",
    "rev.none": "No versions",
    "rev.noneHint": "Versions appear from the next save on.",
    "rev.byActor": " · {actor}",
    "rev.nodesN": "{n} nodes",
    "rev.current": "current",
    "rev.restore": "Restore",
    "rev.params": "Parameters",
    "rev.noneLower": "none",
    "rev.nodesEdges": "{nodes} nodes · {edges} links",
    "rev.confirmTitle": "Restore version {v}?",
    "rev.confirmDesc": "The workflow goes back to how it was in that version and a new one is created.",
    "rev.confirmDirty": " The unsaved changes on the canvas are lost.",
  },
  it: {
    "rev.restored": "Ripristinata la versione: {name}",
    "rev.title": "Versioni",
    "rev.subtitle": "Ogni salvataggio crea una versione. Ripristinarne una ne crea una nuova uguale: le altre restano.",
    "rev.none": "Nessuna versione",
    "rev.noneHint": "Le versioni compaiono dal prossimo salvataggio.",
    "rev.byActor": " · {actor}",
    "rev.nodesN": "{n} nodi",
    "rev.current": "attuale",
    "rev.restore": "Ripristina",
    "rev.params": "Parametri",
    "rev.noneLower": "nessuno",
    "rev.nodesEdges": "{nodes} nodi · {edges} collegamenti",
    "rev.confirmTitle": "Ripristinare la versione {v}?",
    "rev.confirmDesc": "Il workflow torna com'era in quella versione e se ne crea una nuova.",
    "rev.confirmDirty": " Le modifiche non salvate sul canvas vanno perse.",
  },
};

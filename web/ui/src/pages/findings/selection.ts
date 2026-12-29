// Selezione dei finding per le azioni in blocco, condivisa fra la riga, il
// gruppo per host e la tabella.

/** Selezione dei finding per le azioni in blocco; null se il ruolo non può scrivere. */
export interface Selection {
  has: (id: number) => boolean;
  set: (ids: number[], on: boolean) => void;
}

/** Stato della casella di un gruppo di finding: tutti, alcuni o nessuno selezionati. */
export function groupState(ids: number[], sel: Selection): boolean | "indeterminate" {
  const n = ids.filter((id) => sel.has(id)).length;
  return n === 0 ? false : n === ids.length ? true : "indeterminate";
}

/** Numero di colonne della tabella (esclusa la casella di selezione). */
export const COLUMNS = 7;

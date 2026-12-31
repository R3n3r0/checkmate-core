// Il dizionario completo, assemblato dai moduli namespace in ./ns. Ogni file
// lì esporta `bundle: Bundle`; li raccogliamo con import.meta.glob così un
// nuovo namespace entra senza toccare questo file (né conflitti di merge).

import type { Bundle, Locale, Table } from "./types";

export type { Locale };

const mods = import.meta.glob<{ bundle: Bundle }>("./ns/*.ts", { eager: true });

function merge(locale: Locale): Table {
  return Object.assign({}, ...Object.values(mods).map((m) => m.bundle[locale]));
}

export const DICT: Record<Locale, Table> = {
  en: merge("en"),
  it: merge("it"),
};

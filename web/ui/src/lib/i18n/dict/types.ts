// Tipi del dizionario i18n. Una "tabella" mappa chiavi piatte e puntate
// (es. "shell.search") alla stringa tradotta; un "bundle" tiene le due lingue.

export type Locale = "en" | "it";

export type Table = Record<string, string>;

export type Bundle = Record<Locale, Table>;

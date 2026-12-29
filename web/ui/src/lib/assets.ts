// Metadati degli host dei finding: proprietario, tag e criticità
// (GET /api/assets). Il server li unisce ai finding per host; qui ci sono le
// regole che la console applica prima di mandarli (le stesse del server, così
// l'errore si vede subito) e la vista della pagina Asset, che unisce gli host
// con finding aperti a quelli che hanno solo i metadati.
//
// Questo modulo è un barrel: le definizioni stanno nei file di ./assets/,
// divise per dominio, e qui si ri-esporta l'API pubblica invariata.

export * from "./assets/criticality";
export * from "./assets/status";
export * from "./assets/metadata";
export * from "./assets/rows";

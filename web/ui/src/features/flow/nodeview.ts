// Ciò che un nodo del canvas mostra di sé, ricavato dai dati senza React:
// riassunto della config, etichette leggibili delle porte, ingressi da tenere
// in vista ed esito dell'ultimo run (finding per gravità, durata, archi che
// hanno portato dati).
//
// Barrel: l'implementazione è spezzata per dominio sotto ./nodeview/, ma
// l'API pubblica di questo modulo resta identica.

export * from "./nodeview/config-summary";
export * from "./nodeview/ports";
export * from "./nodeview/run";

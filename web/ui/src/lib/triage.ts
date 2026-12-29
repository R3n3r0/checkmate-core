// Triage dei finding: la decisione di una persona (presa in carico, rischio
// accettato, falso positivo, corretto in attesa di verifica), separata dallo
// stato aperto/risolto che decidono i run. Il server la valida e la applica
// (services/findings/triage.go); qui ci sono nomi, colori, le stesse regole
// del form (così l'errore si vede subito) e lo stesso calcolo per la
// modalità demo. Le regole con il ciclo di vita sono in
// docs/plugin-dev/03-findings.md, «Il triage».
//
// Questo modulo è un barrel: le definizioni stanno in triage/ divise per
// dominio (stati e filtri, limiti, date, calcolo), qui si ri-esporta l'API.

export * from "./triage/states";
export * from "./triage/limits";
export * from "./triage/dates";
export * from "./triage/apply";

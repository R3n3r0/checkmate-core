// Tutte le chiamate all'API passano di qui: le pagine non conoscono né i
// percorsi né la modalità demo. In demo ogni funzione risponde con i dati di
// mock.ts (copie mutabili in memoria, così creare un host o salvare un flow ha
// un effetto visibile finché la pagina resta aperta).
//
// Il modulo è diviso per dominio nella cartella co-locata ./endpoints/: questo
// file è solo il barrel che ri-esporta l'API pubblica, invariata. Gli helper
// demo condivisi (state, findings-demo, runs-demo, workflow-demo) restano
// interni e non sono ri-esportati.

export * from "./endpoints/plugins";
export * from "./endpoints/workflow";
export * from "./endpoints/playbook";
export * from "./endpoints/catalog";
export * from "./endpoints/runs";
export * from "./endpoints/triggers";
export * from "./endpoints/inventory";
export * from "./endpoints/findings";
export * from "./endpoints/export";
export * from "./endpoints/asset";
export * from "./endpoints/dashboard";
export * from "./endpoints/audit";
export * from "./endpoints/settings";
export * from "./endpoints/capabilities";
export * from "./endpoints/approvals";
export * from "./endpoints/engagements";

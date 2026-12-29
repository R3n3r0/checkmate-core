// Dati di esempio per la modalità demo: la console resta navigabile anche
// senza server (o aperta come file statico). Sono verosimili ma inventati.
//
// Barrel: i dati sono divisi per dominio in ./mock/*, qui ri-esportati così
// che l'API pubblica del modulo (gli stessi simboli MOCK_*) resti invariata.

export { MOCK_PLUGINS } from "./mock/plugins";
export { MOCK_EXEC } from "./mock/exec";
export { MOCK_HOSTS, MOCK_SERVICES, MOCK_PORTS } from "./mock/inventory";
export { MOCK_WORKFLOWS, MOCK_TRIGGERS, MOCK_RUNS } from "./mock/workflows";
export { MOCK_FINDINGS } from "./mock/findings";
export { MOCK_TRIAGE, MOCK_ASSETS, MOCK_EVENTS } from "./mock/findings-meta";
export { MOCK_AUDIT } from "./mock/audit";
export { MOCK_APPROVALS } from "./mock/approvals";
export { MOCK_LLM_SETTINGS } from "./mock/settings";
export { MOCK_ENGAGEMENTS, MOCK_ENGAGEMENT_RUNS } from "./mock/engagements";

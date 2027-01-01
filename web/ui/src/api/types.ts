// Tipi dell'API REST. Rispecchiano i DTO Go (dto/, plugincontract/,
// pluginhost.Entry) e, per findings/dashboard/audit, il contratto concordato
// con il backend: se una forma cambia, si corregge qui e in endpoints.ts.
//
// Questo modulo è un barrel: le definizioni vivono nei moduli di dominio sotto
// ./types/, qui ri-esportati per tenere invariata l'API pubblica "@/api/types".

export * from "./types/common";
export * from "./types/plugin";
export * from "./types/workflow-def";
export * from "./types/runs";
export * from "./types/trigger";
export * from "./types/inventory";
export * from "./types/findings";
export * from "./types/asset";
export * from "./types/dashboard";
export * from "./types/audit";
export * from "./types/settings";
export * from "./types/approvals";
export * from "./types/engagement";
export * from "./types/catalog";

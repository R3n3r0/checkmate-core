// Primitive condivise dall'API REST (gravità e criticità): usate da più domini.

export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Criticità di un host per l'organizzazione, data dall'utente. */
export type Criticality = "low" | "medium" | "high" | "critical";

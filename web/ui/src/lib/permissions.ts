// Ruoli e permessi della console. Il server decide comunque (middleware/guard.go):
// qui si nascondono o disattivano le azioni che verrebbero rifiutate.
//
//   - admin: tutto, anche installare e disinstallare plugin e cambiare le
//     impostazioni del server (modello LLM dell'agente);
//   - operator: tutto tranne plugin e impostazioni del server;
//   - viewer: solo lettura.

export type Role = "admin" | "operator" | "viewer";

export interface Permissions {
  role: Role | null;
  /** Creare, modificare, cancellare ed eseguire (POST, PUT, DELETE). */
  write: boolean;
  /** Installare e disinstallare plugin. */
  managePlugins: boolean;
  /** Cambiare le impostazioni del server (modello LLM dell'agente, scadenze SLA) e provare la connessione LLM. */
  manageSettings: boolean;
}

/** Chiavi i18n dei ruoli: usa t(ROLE_KEY[r]). */
export const ROLE_KEY: Record<Role, string> = {
  admin: "role.admin",
  operator: "role.operator",
  viewer: "role.viewer",
};

const ROLES: readonly string[] = ["admin", "operator", "viewer"];

export function isRole(r: unknown): r is Role {
  return typeof r === "string" && ROLES.includes(r);
}

/** Permessi di un ruolo. Un ruolo sconosciuto non può nulla (fail-closed). */
export function permissionsFor(role: string | null | undefined): Permissions {
  if (!isRole(role)) return { role: null, write: false, managePlugins: false, manageSettings: false };
  return {
    role,
    write: role === "admin" || role === "operator",
    managePlugins: role === "admin",
    manageSettings: role === "admin",
  };
}

/** Perché un'azione è disattivata, come chiave i18n (usa t); undefined se è permessa. */
export function denyReasonKey(p: Permissions, action: "write" | "managePlugins" | "manageSettings"): string | undefined {
  if (p[action]) return undefined;
  if (action === "managePlugins" && p.write) return "deny.plugins";
  if (action === "manageSettings") return "deny.settings";
  return "deny.readonly";
}

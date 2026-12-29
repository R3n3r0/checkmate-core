// Chi sta usando la console: GET /api/me, con il token salvato o con il
// cookie della sessione SSO. Un 401 qui non apre il dialog del token: con
// l'SSO configurato (GET /auth/config) la console mostra la schermata di login.

import { ApiError, send, UnreachableError } from "./client";
import { isDemo } from "./mode";

export type AuthMode = "oidc" | "token" | "apikey" | "none";

export interface Me {
  user: string;
  email: string;
  role: string;
  auth: AuthMode;
  /** Lavora per team: vede solo i workflow e gli asset dei suoi teams e quelli comuni. */
  per_team?: boolean;
  teams?: string[];
}

export type Session = { status: "ok"; me: Me } | { status: "login"; oidc: boolean; message: string };

const DEMO_ME: Me = { user: "demo", email: "", role: "admin", auth: "none" };

async function errorText(r: Response): Promise<string> {
  try {
    const b = (await r.json()) as { error?: string };
    if (typeof b?.error === "string") return b.error;
  } catch {
    /* body non JSON */
  }
  return r.statusText || `HTTP ${r.status}`;
}

/** Dice se il server offre l'accesso con SSO. */
export async function authConfig(): Promise<{ oidc: boolean }> {
  if (isDemo()) return { oidc: false };
  try {
    const r = await fetch("/auth/config");
    if (!r.ok || !(r.headers.get("Content-Type") ?? "").includes("json")) return { oidc: false };
    const b = (await r.json()) as { oidc?: unknown };
    return { oidc: b.oidc === true };
  } catch {
    return { oidc: false };
  }
}

export async function loadSession(): Promise<Session> {
  if (isDemo()) return { status: "ok", me: DEMO_ME };
  const r = await send("/api/me");
  if (r.status === 401) {
    const [{ oidc }, message] = await Promise.all([authConfig(), errorText(r)]);
    return { status: "login", oidc, message };
  }
  // Un server senza /api/me (versione precedente) decide da sé: la console
  // non nasconde nulla.
  if (r.status === 404) return { status: "ok", me: { user: "", email: "", role: "admin", auth: "token" } };
  if (!r.ok) throw new ApiError(r.status, await errorText(r));
  if (!(r.headers.get("Content-Type") ?? "").includes("json")) throw new UnreachableError("risposta non JSON dall'API");
  return { status: "ok", me: (await r.json()) as Me };
}

/** Verifica un token prima di salvarlo: true se l'API lo accetta. */
export async function tokenWorks(token: string): Promise<boolean> {
  const r = await send("/api/me", undefined, token.trim());
  return r.ok;
}

/** URL di /auth/login che riporta l'utente dov'era. */
export function loginURL(): string {
  const here = window.location.pathname + window.location.search;
  return `/auth/login?next=${encodeURIComponent(here)}`;
}

/**
 * Chiude la sessione SSO sul server. Ritorna la URL del logout presso
 * l'identity provider, se l'IdP lo offre: la console ci manda il browser,
 * altrimenti il prossimo login entrerebbe senza chiedere nulla.
 */
export async function logout(): Promise<string> {
  const r = await send("/auth/logout", { method: "POST" });
  if (!r.ok) throw new ApiError(r.status, await errorText(r));
  if (r.status === 204) return "";
  try {
    const b = (await r.json()) as { logout_url?: unknown };
    return typeof b.logout_url === "string" && /^https?:\/\//.test(b.logout_url) ? b.logout_url : "";
  } catch {
    return "";
  }
}

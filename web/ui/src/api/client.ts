// Trasporto HTTP verso l'API. Con API_TOKEN impostato sul server ogni chiamata
// porta "Authorization: Bearer <token>". Alla prima risposta 401 si apre il
// dialog del token con il messaggio del server (con ADMIN_TOKEN, ad esempio,
// l'installazione dei plugin spiega che serve il token di amministrazione) e la
// richiesta viene ripetuta una sola volta. Il token si salva solo se il
// secondo tentativo passa: un token sbagliato non resta in localStorage.
//
// Con l'SSO l'autenticazione è il cookie HttpOnly della sessione, che il
// browser allega da solo: la console non lo vede e non lo gestisce (vedi
// session.ts per login, utente e logout).

import { readStore, TOKEN_KEY, writeStore } from "@/lib/storage";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** Errore di rete o risposta che non viene dall'API (server spento, proxy). */
export class UnreachableError extends Error {
  constructor(message = "API non raggiungibile") {
    super(message);
    this.name = "UnreachableError";
  }
}

export function getToken(): string {
  return readStore(TOKEN_KEY);
}

// Chi dipende dal token (la sessione in session.ts) si ricarica quando cambia.
const tokenListeners = new Set<() => void>();

export function onTokenChange(fn: () => void): () => void {
  tokenListeners.add(fn);
  return () => tokenListeners.delete(fn);
}

export function setToken(token: string): void {
  writeStore(TOKEN_KEY, token.trim());
  tokenListeners.forEach((l) => l());
}

// Chi mostra il dialog del token si registra qui (TokenDialogProvider). Senza
// registrazione — nei test — un 401 diventa subito un ApiError.
type TokenPrompt = (message: string) => Promise<string | null>;
let prompt: TokenPrompt | null = null;
let pending: Promise<string | null> | null = null;

export function registerTokenPrompt(fn: TokenPrompt | null): void {
  prompt = fn;
}

// Più query che falliscono insieme condividono un solo dialog. Lo usa anche la
// schermata di login ("Usa un token API").
export function askToken(message: string): Promise<string | null> {
  if (!prompt) return Promise.resolve(null);
  if (!pending) {
    pending = prompt(message).finally(() => {
      pending = null;
    });
  }
  return pending;
}

async function errorMessage(r: Response): Promise<string> {
  try {
    const body = (await r.clone().json()) as { error?: string };
    if (body && typeof body.error === "string") return body.error;
  } catch {
    /* body non JSON */
  }
  return r.statusText || `HTTP ${r.status}`;
}

function withAuth(init: RequestInit | undefined, token: string): RequestInit {
  const headers = new Headers(init?.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return { ...init, headers };
}

/**
 * Manda la richiesta con il token salvato (o quello indicato), senza gestire
 * gli errori: per chi deve distinguere da sé un 401 (sessione, sonda).
 * Il cookie della sessione SSO parte comunque, perché la richiesta è
 * same-origin.
 */
export async function send(path: string, init?: RequestInit, token = getToken()): Promise<Response> {
  try {
    return await fetch(path, withAuth(init, token));
  } catch {
    throw new UnreachableError();
  }
}

/** Esegue la richiesta gestendo il 401; ritorna la Response già verificata. */
export async function request(path: string, init?: RequestInit, opts: { prompt?: boolean } = {}): Promise<Response> {
  let r = await send(path, init);
  if (r.status === 401 && opts.prompt !== false) {
    const why = await errorMessage(r);
    const token = await askToken(why || "Questo server richiede un token API (API_TOKEN)");
    if (token) {
      try {
        r = await fetch(path, withAuth(init, token.trim()));
      } catch {
        throw new UnreachableError();
      }
      if (r.status !== 401) setToken(token);
    }
  }
  if (!r.ok) throw new ApiError(r.status, await errorMessage(r));
  return r;
}

/** Richiesta JSON: il body, se c'è, viene serializzato. */
export async function api<T>(path: string, init?: RequestInit & { json?: unknown }): Promise<T> {
  const { json, ...rest } = init ?? {};
  const opts: RequestInit = { ...rest };
  if (json !== undefined) {
    opts.body = JSON.stringify(json);
    opts.headers = { ...(rest.headers as Record<string, string> | undefined), "Content-Type": "application/json" };
  }
  const r = await request(path, opts);
  if (r.status === 204) return undefined as T;
  const ct = r.headers.get("Content-Type") ?? "";
  // Una pagina HTML al posto del JSON vuol dire che /api non esiste su questo
  // server (es. la console servita da un file server statico).
  if (!ct.includes("json")) throw new UnreachableError("risposta non JSON dall'API");
  return (await r.json()) as T;
}

/** Costruisce la query string saltando i valori vuoti. */
export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

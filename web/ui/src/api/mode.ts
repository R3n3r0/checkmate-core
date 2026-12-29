// Modalità della console: "live" sull'API vera, "demo" con dati di esempio
// quando l'API non è raggiungibile. Si decide una volta all'avvio sondando
// GET /api/plugins; dalle impostazioni si può riprovare.

import { useSyncExternalStore } from "react";
import { ApiError, request, UnreachableError } from "./client";

export type Mode = "probing" | "live" | "demo";

let mode: Mode = "probing";
const listeners = new Set<() => void>();

export function getMode(): Mode {
  return mode;
}

export function setMode(m: Mode): void {
  if (m === mode) return;
  mode = m;
  listeners.forEach((l) => l());
}

export function useMode(): Mode {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => mode,
  );
}

export function isDemo(): boolean {
  return mode === "demo";
}

/** Sonda l'API. Un errore HTTP (anche 401) vuol dire server vivo. */
export async function probe(): Promise<Mode> {
  setMode("probing");
  try {
    // Niente dialog del token qui: un 401 lo gestisce la sessione (schermata
    // di login con l'SSO) o la prima query della pagina.
    const r = await request("/api/plugins", undefined, { prompt: false });
    const ct = r.headers.get("Content-Type") ?? "";
    setMode(ct.includes("json") ? "live" : "demo");
  } catch (e) {
    // 404 vuol dire che /api non esiste (console servita da un file server
    // statico); 502/503/504 arrivano da un proxy (es. il dev server di Vite) col
    // backend spento: per la console è come non averlo.
    if (e instanceof ApiError && ![404, 502, 503, 504].includes(e.status)) setMode("live");
    else if (e instanceof UnreachableError) setMode("demo");
    else setMode("demo");
  }
  return mode;
}

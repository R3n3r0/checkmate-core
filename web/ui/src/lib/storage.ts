// localStorage può mancare o lanciare (finestra privata, dati del sito
// bloccati): ogni accesso passa di qui e la console funziona anche senza.

export function readStore(key: string): string {
  try {
    return window.localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

export function writeStore(key: string, value: string): void {
  try {
    if (value) window.localStorage.setItem(key, value);
    else window.localStorage.removeItem(key);
  } catch {
    /* non persistito: resta valido per la sessione */
  }
}

export const TOKEN_KEY = "checkmate.token";
export const THEME_KEY = "checkmate.theme";
export const SIDEBAR_KEY = "checkmate.sidebar";
export const LOCALE_KEY = "checkmate.locale";

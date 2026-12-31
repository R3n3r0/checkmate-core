// i18n della console: inglese di default, italiano a scelta. La lingua resta
// in localStorage; al primo accesso segue quella del browser. Rispecchia il
// pattern di useTheme: un context leggero, zero dipendenze esterne.

import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { LOCALE_KEY, readStore, writeStore } from "@/lib/storage";
import { DICT, type Locale } from "./dict";

export type { Locale };

export type TParams = Record<string, string | number>;

interface I18nCtx {
  locale: Locale;
  setLocale: (l: Locale) => void;
  toggle: () => void;
  t: (key: string, vars?: TParams) => string;
}

const Ctx = createContext<I18nCtx | null>(null);

export function initialLocale(): Locale {
  const saved = readStore(LOCALE_KEY);
  if (saved === "en" || saved === "it") return saved;
  try {
    return navigator.language.toLowerCase().startsWith("it") ? "it" : "en";
  } catch {
    return "en";
  }
}

function applyLang(l: Locale) {
  try {
    document.documentElement.lang = l;
  } catch {
    /* ambiente senza document: niente da fare */
  }
}

function interpolate(s: string, vars?: TParams): string {
  if (!vars) return s;
  return s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
}

// Lingua attiva a livello di modulo, tenuta in sincrono dal provider. Serve
// ai contesti senza hook: le funzioni di logica in lib/ e le class component
// (ErrorBoundary). Resta reattiva perché il componente che le usa è comunque
// iscritto al context tramite useT e ri-renderizza al cambio di lingua.
let activeLocale: Locale = "en";

/**
 * Imposta la lingua attiva a livello di modulo. Lo usa il provider; fuori da
 * React serve a chi deve tradurre prima del primo render (es. i test).
 */
export function setActiveLocale(l: Locale) {
  activeLocale = l;
  applyLang(l);
}

/** Traduttore non-reattivo per i contesti fuori da React (lib/, class). */
export function tr(key: string, vars?: TParams): string {
  const raw = DICT[activeLocale][key] ?? DICT.en[key] ?? key;
  return interpolate(raw, vars);
}

/** Tag BCP-47 della lingua attiva, per Intl (date e numeri). */
export function localeTag(): string {
  return activeLocale === "it" ? "it-IT" : "en-GB";
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    const l = initialLocale();
    setActiveLocale(l);
    return l;
  });

  const setLocale = useCallback((l: Locale) => {
    writeStore(LOCALE_KEY, l);
    setActiveLocale(l);
    setLocaleState(l);
  }, []);

  const toggle = useCallback(() => setLocale(locale === "en" ? "it" : "en"), [locale, setLocale]);

  const t = useCallback(
    (key: string, vars?: TParams) => {
      const raw = DICT[locale][key] ?? DICT.en[key] ?? key;
      return interpolate(raw, vars);
    },
    [locale],
  );

  const value = useMemo(() => ({ locale, setLocale, toggle, t }), [locale, setLocale, toggle, t]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useI18n(): I18nCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useI18n fuori da I18nProvider");
  return c;
}

// Scorciatoia per i componenti che vogliono solo tradurre.
export function useT() {
  return useI18n().t;
}

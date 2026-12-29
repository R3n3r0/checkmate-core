// Tema scuro di default, chiaro a richiesta. La scelta resta in localStorage;
// la classe "light" sull'<html> ribalta i token di index.css.

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { readStore, THEME_KEY, writeStore } from "./storage";

export type Theme = "dark" | "light";

interface ThemeCtx {
  theme: Theme;
  setTheme: (t: Theme) => void;
  toggle: () => void;
}

const Ctx = createContext<ThemeCtx | null>(null);

function initialTheme(): Theme {
  const t: Theme = readStore(THEME_KEY) === "light" ? "light" : "dark";
  // Applicato subito, prima del primo render: niente lampo di tema sbagliato.
  applyTheme(t);
  return t;
}

export function applyTheme(t: Theme) {
  const root = document.documentElement;
  root.classList.toggle("light", t === "light");
  root.classList.toggle("dark", t === "dark");
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<Theme>(initialTheme);
  useEffect(() => applyTheme(theme), [theme]);
  const setTheme = useCallback((t: Theme) => {
    writeStore(THEME_KEY, t);
    setThemeState(t);
  }, []);
  const toggle = useCallback(() => setTheme(theme === "dark" ? "light" : "dark"), [theme, setTheme]);
  return <Ctx.Provider value={{ theme, setTheme, toggle }}>{children}</Ctx.Provider>;
}

export function useTheme(): ThemeCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useTheme fuori da ThemeProvider");
  return c;
}

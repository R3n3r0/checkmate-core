// Struttura della console: sidebar comprimibile (sheet su mobile), barra in
// alto con ricerca globale, badge demo, tema e menu dell'utente. Con l'SSO e
// senza sessione mostra la schermata di login al posto della console.

import { useEffect, useState } from "react";
import { Outlet, useLocation } from "react-router";
import { Loader2, Menu, Moon, PanelLeft, Search, Sun } from "lucide-react";
import { cn } from "@/lib/utils";
import { NAV } from "./nav";
import { CommandPalette } from "./CommandPalette";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { useTheme } from "@/lib/theme";
import { useT } from "@/lib/i18n";
import { useMode } from "@/api/mode";
import { useSession } from "@/hooks/api";
import { readStore, SIDEBAR_KEY, writeStore } from "@/lib/storage";
import Login from "@/pages/Login";
import { Logo } from "./app-shell/Logo";
import { NavItems } from "./app-shell/NavItems";
import { ModeBadge } from "./app-shell/ModeBadge";
import { UserMenu } from "./app-shell/UserMenu";
import { LocaleToggle } from "./app-shell/LocaleToggle";

export function AppShell() {
  const [collapsed, setCollapsed] = useState(() => readStore(SIDEBAR_KEY) === "collapsed");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const { theme, toggle } = useTheme();
  const t = useT();
  const loc = useLocation();
  const mode = useMode();
  const session = useSession();
  // L'editor dei workflow vuole tutta l'altezza, senza padding né scroll.
  const fullBleed = /^\/workflows\/(new|\d+)/.test(loc.pathname);

  useEffect(() => writeStore(SIDEBAR_KEY, collapsed ? "collapsed" : ""), [collapsed]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setCmdOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const navKey = NAV.find((n) => (n.to === "/" ? loc.pathname === "/" : loc.pathname.startsWith(n.to)))?.label;
  const title = navKey ? t(navKey) : "";

  // Le pagine partono solo quando si sa chi è l'utente: con l'SSO e senza
  // sessione le loro query aprirebbero il dialog del token sopra il login.
  const ready = mode !== "live" || !!session.data || !!session.error;
  if (mode === "live" && session.data?.status === "login" && session.data.oidc) return <Login />;

  return (
    <div className="flex h-dvh overflow-hidden">
      <aside
        className={cn(
          "hidden shrink-0 flex-col border-r border-sidebar-border bg-sidebar transition-[width] duration-200 md:flex",
          collapsed ? "w-14" : "w-60",
        )}
      >
        <div className={cn("flex h-14 items-center border-b border-sidebar-border px-3", collapsed && "justify-center px-0")}>
          <Logo compact={collapsed} />
        </div>
        <div className={cn("flex-1 overflow-y-auto p-3", collapsed && "px-2")}>
          <NavItems collapsed={collapsed} />
        </div>
        <div className={cn("border-t border-sidebar-border p-3 text-[11px] text-muted-foreground", collapsed && "hidden")}>
          checkmate · console v0.2
        </div>
      </aside>

      <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent side="left" className="w-64 bg-sidebar p-0">
          <SheetTitle className="sr-only">{t("shell.nav")}</SheetTitle>
          <div className="flex h-14 items-center border-b px-3">
            <Logo />
          </div>
          <div className="p-3">
            <NavItems collapsed={false} onNavigate={() => setMobileOpen(false)} />
          </div>
        </SheetContent>
      </Sheet>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-2 border-b bg-background/80 px-3 backdrop-blur sm:px-4">
          <Button variant="ghost" size="icon" className="md:hidden" onClick={() => setMobileOpen(true)} aria-label={t("shell.menu")}>
            <Menu />
          </Button>
          <Button variant="ghost" size="icon" className="hidden md:inline-flex" onClick={() => setCollapsed(!collapsed)} aria-label={t("shell.collapseSidebar")}>
            <PanelLeft />
          </Button>
          <h1 className="truncate text-sm font-medium">{title}</h1>
          <div className="flex-1" />
          <button
            type="button"
            onClick={() => setCmdOpen(true)}
            className="flex h-9 items-center gap-2 rounded-md border bg-muted/40 px-2.5 text-sm text-muted-foreground transition-colors hover:bg-accent sm:w-64"
          >
            <Search className="size-4" />
            <span className="hidden flex-1 text-left sm:inline">{t("shell.search")}</span>
            <kbd className="hidden rounded border bg-background px-1.5 font-mono text-[10px] sm:inline">⌘K</kbd>
          </button>
          <ModeBadge />
          <LocaleToggle />
          <Button variant="ghost" size="icon" onClick={toggle} aria-label={t("shell.toggleTheme")}>
            {theme === "dark" ? <Sun /> : <Moon />}
          </Button>
          <UserMenu />
        </header>
        <main className={cn("min-h-0 flex-1", fullBleed ? "overflow-hidden" : "overflow-y-auto")}>
          {!ready ? (
            <div className="flex h-full items-center justify-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" /> {t("shell.checkingAccess")}
            </div>
          ) : fullBleed ? (
            <ErrorBoundary resetKey={loc.pathname}>
              <Outlet />
            </ErrorBoundary>
          ) : (
            <div className="mx-auto w-full max-w-[1400px] p-4 sm:p-6">
              <ErrorBoundary resetKey={loc.pathname}>
                <Outlet />
              </ErrorBoundary>
            </div>
          )}
        </main>
      </div>
      {ready && <CommandPalette open={cmdOpen} onOpenChange={setCmdOpen} />}
    </div>
  );
}

export function PageHeader({ title, description, actions }: { title: string; description?: string; actions?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-xl font-semibold tracking-tight">{title}</h2>
        {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

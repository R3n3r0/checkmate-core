// Voci di navigazione raggruppate: nella sidebar compressa diventano solo
// icone con tooltip, altrimenti mostrano l'etichetta sotto il titolo gruppo.

import { NavLink } from "react-router";
import { cn } from "@/lib/utils";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useT } from "@/lib/i18n";
import { NAV } from "../nav";

export function NavItems({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  const t = useT();
  const groups = [...new Set(NAV.map((n) => n.group))];
  return (
    <nav className="flex flex-col gap-4">
      {groups.map((g) => (
        <div key={g} className="flex flex-col gap-0.5">
          {!collapsed && <div className="px-2.5 pb-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground/70">{t(g)}</div>}
          {NAV.filter((n) => n.group === g).map((n) => {
            const link = (
              <NavLink
                key={n.to}
                to={n.to}
                end={n.to === "/"}
                onClick={onNavigate}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-sidebar-foreground/80 transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
                    isActive && "bg-sidebar-accent font-medium text-sidebar-foreground",
                    collapsed && "justify-center px-0",
                  )
                }
              >
                <n.icon className="size-4 shrink-0" />
                {!collapsed && t(n.label)}
              </NavLink>
            );
            return collapsed ? (
              <Tooltip key={n.to}>
                <TooltipTrigger asChild>{link}</TooltipTrigger>
                <TooltipContent side="right">{t(n.label)}</TooltipContent>
              </Tooltip>
            ) : (
              link
            );
          })}
        </div>
      ))}
    </nav>
  );
}

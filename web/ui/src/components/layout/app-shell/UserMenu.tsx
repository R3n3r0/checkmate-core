// Menu dell'utente: chi è, con che ruolo, e come uscire.

import { useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { KeyRound, LogOut, Settings, UserRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { getToken, setToken } from "@/api/client";
import { logout, type AuthMode } from "@/api/session";
import { useSession } from "@/hooks/api";
import { isRole, ROLE_LABEL } from "@/lib/permissions";
import { errorText } from "@/lib/format";

const AUTH_LABEL: Record<AuthMode, string> = {
  oidc: "accesso con SSO",
  token: "token API",
  apikey: "token API della console",
  none: "nessuna autenticazione (solo locale)",
};

export function UserMenu() {
  const nav = useNavigate();
  const qc = useQueryClient();
  const session = useSession();
  const me = session.data?.status === "ok" ? session.data.me : null;
  const role = me && isRole(me.role) ? me.role : null;
  const name = me?.auth === "oidc" ? me.user || me.email : me?.auth === "token" ? (me.user === "admin-token" ? "Token di amministrazione" : "Token API") : "Accesso locale";

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label="Utente e impostazioni">
          {me?.auth === "oidc" ? <UserRound /> : <KeyRound />}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-64">
        <DropdownMenuLabel className="space-y-1 font-normal">
          <div className="truncate text-sm font-medium">{me ? name : "…"}</div>
          {me?.email && <div className="truncate text-xs text-muted-foreground">{me.email}</div>}
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            {role && (
              <Badge variant="outline" className="text-[11px]">
                {role} · {ROLE_LABEL[role]}
              </Badge>
            )}
            {me && <span className="text-[11px] text-muted-foreground">{AUTH_LABEL[me.auth] ?? me.auth}</span>}
          </div>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => nav("/settings")}>
          <Settings /> Impostazioni e token
        </DropdownMenuItem>
        {me?.auth === "oidc" && (
          <DropdownMenuItem
            onSelect={async () => {
              try {
                const idp = await logout();
                if (idp) {
                  window.location.assign(idp);
                  return;
                }
                await qc.resetQueries();
                toast.success("Sessione chiusa");
              } catch (e) {
                toast.error(errorText(e));
              }
            }}
          >
            <LogOut /> Esci
          </DropdownMenuItem>
        )}
        {getToken() && (
          <DropdownMenuItem
            onSelect={() => {
              setToken("");
              void qc.invalidateQueries();
              toast.success("Token rimosso da questo browser");
            }}
          >
            <LogOut /> Dimentica il token
          </DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

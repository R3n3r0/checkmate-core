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
import { isRole, ROLE_KEY } from "@/lib/permissions";
import { errorText } from "@/lib/format";
import { useT } from "@/lib/i18n";

const AUTH_KEY: Record<AuthMode, string> = {
  oidc: "auth.oidc",
  token: "auth.token",
  apikey: "auth.apikey",
  none: "auth.none",
};

export function UserMenu() {
  const nav = useNavigate();
  const qc = useQueryClient();
  const session = useSession();
  const t = useT();
  const me = session.data?.status === "ok" ? session.data.me : null;
  const role = me && isRole(me.role) ? me.role : null;
  const name = me?.auth === "oidc" ? me.user || me.email : me?.auth === "token" ? (me.user === "admin-token" ? t("user.adminToken") : t("user.apiToken")) : t("user.localAccess");

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={t("user.aria")}>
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
                {role} · {t(ROLE_KEY[role])}
              </Badge>
            )}
            {me && <span className="text-[11px] text-muted-foreground">{AUTH_KEY[me.auth] ? t(AUTH_KEY[me.auth]) : me.auth}</span>}
          </div>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => nav("/settings")}>
          <Settings /> {t("user.settingsTokens")}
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
                toast.success(t("user.sessionClosed"));
              } catch (e) {
                toast.error(errorText(e));
              }
            }}
          >
            <LogOut /> {t("user.logout")}
          </DropdownMenuItem>
        )}
        {getToken() && (
          <DropdownMenuItem
            onSelect={() => {
              setToken("");
              void qc.invalidateQueries();
              toast.success(t("user.tokenRemoved"));
            }}
          >
            <LogOut /> {t("user.forgetToken")}
          </DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

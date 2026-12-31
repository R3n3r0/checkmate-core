// Schermata di accesso: compare quando l'API richiede l'autenticazione e il
// server ha l'SSO configurato. Il token API resta un'alternativa.

import { useState } from "react";
import { KeyRound, LogIn } from "lucide-react";
import { toast } from "sonner";
import { askToken, setToken } from "@/api/client";
import { loginURL, tokenWorks } from "@/api/session";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { errorText } from "@/lib/format";
import { useT } from "@/lib/i18n";

export default function Login({ message }: { message?: string }) {
  const t = useT();
  const [busy, setBusy] = useState(false);

  const enterToken = async () => {
    const tok = await askToken(t("auth.tokenPrompt"));
    if (!tok) return;
    setBusy(true);
    try {
      if (await tokenWorks(tok)) {
        setToken(tok); // ricarica la sessione
        toast.success(t("auth.tokenOk"));
      } else {
        toast.error(t("auth.tokenBad"));
      }
    } catch (e) {
      toast.error(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-dvh items-center justify-center bg-background p-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="items-center text-center">
          <svg viewBox="0 0 32 32" fill="none" className="mx-auto mb-2 size-10 text-primary" aria-hidden="true">
            <circle cx="16" cy="16" r="14" stroke="currentColor" strokeWidth="1.4" opacity=".35" />
            <circle cx="16" cy="16" r="8.5" stroke="currentColor" strokeWidth="1.4" opacity=".6" />
            <circle cx="16" cy="16" r="2.6" fill="currentColor" />
            <path d="M16 16 L27 9" stroke="currentColor" strokeWidth="1.6" />
          </svg>
          <CardTitle>{t("auth.loginTitle")}</CardTitle>
          <CardDescription>{t("auth.loginDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Button asChild className="w-full">
            <a href={loginURL()}>
              <LogIn /> {t("auth.ssoBtn")}
            </a>
          </Button>
          <Button variant="ghost" className="w-full text-muted-foreground" onClick={enterToken} disabled={busy}>
            <KeyRound /> {t("auth.tokenBtn")}
          </Button>
          {message && <p className="pt-1 text-center text-xs text-muted-foreground">{message}</p>}
        </CardContent>
      </Card>
    </div>
  );
}

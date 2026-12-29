// Dialog del token: si apre quando l'API risponde 401 e mostra il messaggio
// del server (che con ADMIN_TOKEN spiega che serve il token di
// amministrazione). Sostituisce il window.prompt della vecchia console.

import { useEffect, useRef, useState } from "react";
import { KeyRound, LogIn, ShieldAlert } from "lucide-react";
import { registerTokenPrompt } from "@/api/client";
import { loginURL } from "@/api/session";
import { useAuthConfig } from "@/hooks/api";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Alert, AlertDescription } from "@/components/ui/alert";

export function TokenDialogHost() {
  const [open, setOpen] = useState(false);
  const [message, setMessage] = useState("");
  const [value, setValue] = useState("");
  const resolver = useRef<((t: string | null) => void) | null>(null);

  useEffect(() => {
    registerTokenPrompt(
      (msg) =>
        new Promise<string | null>((resolve) => {
          resolver.current = resolve;
          setMessage(msg);
          setValue("");
          setOpen(true);
        }),
    );
    return () => registerTokenPrompt(null);
  }, []);

  const close = (t: string | null) => {
    resolver.current?.(t);
    resolver.current = null;
    setOpen(false);
  };

  const admin = /ADMIN_TOKEN|amministrazione/i.test(message);
  // Con l'SSO (es. sessione scaduta mentre si lavora) si può rientrare senza token.
  const sso = useAuthConfig().data?.oidc === true;

  return (
    <Dialog open={open} onOpenChange={(o) => !o && close(null)}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {admin ? <ShieldAlert className="size-5 text-sev-high" /> : <KeyRound className="size-5 text-primary" />}
            {admin ? "Serve il token di amministrazione" : "Token API richiesto"}
          </DialogTitle>
          <DialogDescription>
            Il token viene inviato come header <code>Authorization: Bearer</code> e resta salvato in questo browser.
          </DialogDescription>
        </DialogHeader>
        <Alert>
          <AlertDescription className="text-xs">
            <span className="font-medium text-foreground">Messaggio del server:</span> {message}
          </AlertDescription>
        </Alert>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (value.trim()) close(value.trim());
          }}
          className="space-y-4"
        >
          <Input
            autoFocus
            type="password"
            autoComplete="off"
            placeholder={admin ? "ADMIN_TOKEN" : "API_TOKEN"}
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
          <DialogFooter>
            {sso && !admin && (
              <Button type="button" variant="outline" asChild className="sm:mr-auto">
                <a href={loginURL()}>
                  <LogIn /> Accedi con SSO
                </a>
              </Button>
            )}
            <Button type="button" variant="ghost" onClick={() => close(null)}>
              Annulla
            </Button>
            <Button type="submit" disabled={!value.trim()}>
              Usa token e riprova
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// Impostazioni → "Token API e sessioni" (solo admin): i token creati dalla
// console, ciascuno con nome, ruolo, scadenza e team, e le sessioni SSO
// aperte, che l'amministratore può chiudere. Il token si mostra una volta,
// alla creazione: il server ne tiene solo l'impronta.

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { usePermissions } from "@/hooks/api";
import { isDemo } from "@/api/mode";
import { useT } from "@/lib/i18n";
import { Keys } from "./access-card/keys";
import { Sessions } from "./access-card/sessions";

export function AccessCard() {
  const t = useT();
  const perms = usePermissions();
  if (!perms.manageSettings || isDemo()) return null;
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle className="text-sm">{t("acc.title")}</CardTitle>
        <CardDescription>{t("acc.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <Keys />
        <Sessions />
      </CardContent>
    </Card>
  );
}

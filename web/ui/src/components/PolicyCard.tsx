// Impostazioni → "Policy" (solo admin): le regole che negano un nodo prima
// che parta, o gli chiedono un'approvazione, per team, effetti del plugin,
// origine del lancio, segreti e finestre temporali (dentro o fuori da un
// orario); gli
// ambiti autorizzati (le regole "consenti" con i bersagli che i nodi
// net:private di un team possono raggiungere) e la modalità del controllo
// dei bersagli per team. Le regole delle variabili d'ambiente
// (PLUGIN_SECRET_TEAMS) si vedono ma non si toccano; quelle della console si
// creano, modificano, spengono e cancellano qui. Le condizioni e le parole
// sono quelle di lib/policy.

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { usePermissions } from "@/hooks/api";
import { isDemo } from "@/api/mode";
import { useT } from "@/lib/i18n";
import { Rules } from "./policy-card/rules";
import { Scopes } from "./policy-card/scopes";
import { Modes } from "./policy-card/modes";

export function PolicyCard() {
  const t = useT();
  const perms = usePermissions();
  if (!perms.manageSettings || isDemo()) return null;
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle className="text-sm">{t("pol.title")}</CardTitle>
        <CardDescription>
          {t("pol.cardDesc")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <Rules />
        <Scopes />
        <Modes />
      </CardContent>
    </Card>
  );
}

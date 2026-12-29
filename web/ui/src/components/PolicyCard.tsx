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
import { Rules } from "./policy-card/rules";
import { Scopes } from "./policy-card/scopes";
import { Modes } from "./policy-card/modes";

export function PolicyCard() {
  const perms = usePermissions();
  if (!perms.manageSettings || isDemo()) return null;
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle className="text-sm">Policy</CardTitle>
        <CardDescription>
          Le regole negano o chiedono un'approvazione: un nodo che soddisfa tutte le condizioni di una regola che nega non parte, e il run registra quale regola l'ha fermato e perché; con una regola che chiede un'approvazione il nodo aspetta la decisione di un'altra persona nella pagina Approvazioni. Una regola che nega vince sempre.
          Gli ambiti autorizzati dicono quali bersagli i nodi di rete privata di un team possono raggiungere, e la modalità del team dice se il controllo è spento, solo registrato o applicato: in applica netguard rifiuta anche le connessioni del plugin verso host fuori dagli ambiti.
          Le regole dell'ambiente (PLUGIN_SECRET_TEAMS) si cambiano solo lì.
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

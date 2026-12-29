import { useState } from "react";
import { Eye, EyeOff, Moon, RefreshCw, Sun } from "lucide-react";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { LlmSettingsCard } from "@/components/LlmSettingsCard";
import { SlaSettingsCard } from "@/components/SlaSettingsCard";
import { ApprovalsNotifyCard } from "@/components/ApprovalsNotifyCard";
import { AccessCard } from "@/components/AccessCard";
import { PolicyCard } from "@/components/PolicyCard";
import { getToken, setToken } from "@/api/client";
import { probe, useMode } from "@/api/mode";
import { useTheme } from "@/lib/theme";
import { cn } from "@/lib/utils";

const ABOUT = [
  ["Contratto plugin", "Interfaccia transport-agnostic: lo stesso plugin gira come .so in-process (fidato) o come subprocess isolato."],
  ["GUI dichiarativa", "Form e risultati sono generati dal manifest del plugin (JSON Schema + ui), non da codice di terze parti nel browser."],
  ["Flow engine", "Grafo diretto di nodi-plugin (DAG): gli output attraversano gli edge fino ai nodi a valle. Un nodo può iterare, uno che raccoglie chiude il ciclo. Trigger cron per l'esecuzione continua."],
  ["Finding", "I plugin emettono finding nel formato comune; l'host li confronta run dopo run e registra cosa compare, cambia o si risolve."],
  ["Fiducia e firma", "Plugin installabili con firma ed25519 e checksum; i non fidati girano sandboxati (namespace, seccomp, cgroup, rlimit, timeout)."],
];

export default function Settings() {
  const [token, setTok] = useState(getToken());
  const [show, setShow] = useState(false);
  const { theme, setTheme } = useTheme();
  const mode = useMode();
  const qc = useQueryClient();

  return (
    <>
      <PageHeader title="Impostazioni" />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Token API</CardTitle>
            <CardDescription>
              Inviato come <code>Authorization: Bearer</code> e salvato solo in questo browser. Il token di amministrazione (ADMIN_TOKEN) vale anche per le operazioni ordinarie.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                setToken(token);
                void qc.invalidateQueries();
                toast.success(token.trim() ? "Token salvato" : "Token rimosso");
              }}
            >
              <div className="relative flex-1">
                <Input type={show ? "text" : "password"} autoComplete="off" value={token} onChange={(e) => setTok(e.target.value)} placeholder="nessun token" className="pr-9 font-mono" />
                <button type="button" className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground" onClick={() => setShow(!show)} aria-label={show ? "Nascondi" : "Mostra"}>
                  {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </button>
              </div>
              <Button type="submit">Salva</Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Aspetto e connessione</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex gap-2">
              {(["dark", "light"] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => setTheme(t)}
                  className={cn("flex flex-1 items-center justify-center gap-2 rounded-md border px-3 py-2 text-sm", theme === t ? "border-primary bg-primary/10" : "hover:bg-accent")}
                >
                  {t === "dark" ? <Moon className="size-4" /> : <Sun className="size-4" />} {t === "dark" ? "Scuro" : "Chiaro"}
                </button>
              ))}
            </div>
            <div className="flex items-center justify-between rounded-md border px-3 py-2 text-sm">
              <span>
                Modalità: <b>{mode === "live" ? "API live" : mode === "demo" ? "demo (dati di esempio)" : "connessione…"}</b>
              </span>
              <Button
                variant="outline"
                size="sm"
                onClick={async () => {
                  await probe();
                  void qc.invalidateQueries();
                }}
              >
                <RefreshCw /> Riprova
              </Button>
            </div>
          </CardContent>
        </Card>

        <LlmSettingsCard />
        <SlaSettingsCard />
        <ApprovalsNotifyCard />
        <AccessCard />
        <PolicyCard />
      </div>

      <h3 className="mt-8 mb-3 text-sm font-semibold">Informazioni</h3>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {ABOUT.map(([t, d]) => (
          <Card key={t} className="gap-1 py-4">
            <CardHeader className="px-4">
              <CardTitle className="text-sm">{t}</CardTitle>
            </CardHeader>
            <CardContent className="px-4 text-xs text-muted-foreground">{d}</CardContent>
          </Card>
        ))}
      </div>
      <p className="mt-6 text-xs text-muted-foreground">
        checkmate console v0.2 · API documentata su <a className="text-primary hover:underline" href="/docs/index.html">/docs</a>
      </p>
    </>
  );
}

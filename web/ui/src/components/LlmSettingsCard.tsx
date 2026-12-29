// Impostazioni → "Modello LLM (agente)": endpoint OpenAI o compatibile,
// modello di default e chiave API del nodo agent@builtin. La chiave non torna
// mai dal server: la console sa solo se c'è e le ultime quattro cifre, e la
// manda solo quando la si sostituisce. Modificare e provare la connessione è
// riservato agli amministratori; gli altri ruoli vedono i valori in sola
// lettura.

import { useState } from "react";
import { Loader2, PlugZap, Save } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorState } from "@/components/states";
import { useLlmSettings, usePermissions } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { LlmSettings, LlmSettingsUpdate, LlmTestResult } from "@/api/types";
import { denyReason } from "@/lib/permissions";
import { errorText } from "@/lib/format";
import { EffectiveBanner } from "@/components/llm-settings-card/effective-banner";
import { EndpointFields } from "@/components/llm-settings-card/endpoint-fields";
import { HttpSwitch } from "@/components/llm-settings-card/http-switch";
import { ApiKeyField, type KeyMode } from "@/components/llm-settings-card/api-key-field";
import { TestResultBanner } from "@/components/llm-settings-card/test-result-banner";

export function LlmSettingsCard() {
  const q = useLlmSettings();
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle className="text-sm">Modello LLM (agente)</CardTitle>
        <CardDescription>
          Endpoint OpenAI o compatibile (OpenAI, OpenRouter, vLLM, Ollama, LM Studio…) usato dal nodo <code>agent</code>. Vale più di <code>OPENAI_BASE_URL</code> e{" "}
          <code>OPENAI_API_KEY</code>; ogni nodo può scegliere solo un modello diverso, non l'endpoint.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : !q.data ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" /> caricamento…
          </div>
        ) : (
          // La key azzera il form quando il server restituisce un salvataggio nuovo.
          <LlmForm key={q.data.updated_at ?? "nuovo"} data={q.data} />
        )}
      </CardContent>
    </Card>
  );
}

function LlmForm({ data }: { data: LlmSettings }) {
  const perms = usePermissions();
  const canEdit = perms.manageSettings;
  const qc = useQueryClient();
  const [baseUrl, setBaseUrl] = useState(data.base_url);
  const [model, setModel] = useState(data.model);
  const [allowHttp, setAllowHttp] = useState(data.allow_http);
  const [keyMode, setKeyMode] = useState<KeyMode>(data.api_key_set ? "keep" : "replace");
  const [newKey, setNewKey] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<LlmTestResult | null>(null);

  const isHttp = baseUrl.trim().toLowerCase().startsWith("http://");

  function request(): LlmSettingsUpdate {
    const req: LlmSettingsUpdate = { base_url: baseUrl.trim(), model: model.trim(), allow_http: allowHttp };
    if (keyMode === "clear") req.api_key = "";
    else if (keyMode === "replace" && newKey.trim()) req.api_key = newKey.trim();
    return req;
  }

  async function save() {
    setSaving(true);
    try {
      await ep.saveLlmSettings(request());
      setTest(null);
      await qc.invalidateQueries({ predicate: (x) => x.queryKey.includes("llm-settings") });
      toast.success("Impostazioni del modello LLM salvate");
    } catch (e) {
      toast.error(errorText(e));
    } finally {
      setSaving(false);
    }
  }

  async function probe() {
    setTesting(true);
    setTest(null);
    try {
      setTest(await ep.testLlmSettings(request()));
    } catch (e) {
      setTest({ ok: false, endpoint: "", model: "", models: 0, latency_ms: 0, error: errorText(e) });
    } finally {
      setTesting(false);
    }
  }

  return (
    <form
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (canEdit) void save();
      }}
    >
      <EffectiveBanner data={data} />

      <EndpointFields data={data} baseUrl={baseUrl} setBaseUrl={setBaseUrl} model={model} setModel={setModel} canEdit={canEdit} />

      <HttpSwitch allowHttp={allowHttp} setAllowHttp={setAllowHttp} canEdit={canEdit} isHttp={isHttp} />

      <ApiKeyField data={data} keyMode={keyMode} setKeyMode={setKeyMode} newKey={newKey} setNewKey={setNewKey} canEdit={canEdit} />

      {test && <TestResultBanner test={test} />}

      {canEdit ? (
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" onClick={() => void probe()} disabled={testing || saving}>
            {testing ? <Loader2 className="animate-spin" /> : <PlugZap />} Prova connessione
          </Button>
          <Button type="submit" disabled={saving || testing}>
            {saving ? <Loader2 className="animate-spin" /> : <Save />} Salva
          </Button>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">{denyReason(perms, "manageSettings")}.</p>
      )}
    </form>
  );
}

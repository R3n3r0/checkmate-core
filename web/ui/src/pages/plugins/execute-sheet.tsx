// Pannello di esecuzione singola del plugin: il form è generato dallo schema
// di configurazione. Eseguito da solo, il plugin non riceve nulla sugli
// ingressi: quello che serve va messo nella configurazione.

import { useState } from "react";
import { Loader2, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { SchemaForm } from "@/components/SchemaForm";
import { ResultView } from "@/components/ResultView";
import * as ep from "@/api/endpoints";
import type { Plugin, PluginOutput } from "@/api/types";
import { missingRequiredFields, schemaDefaults } from "@/features/schema/schema";
import { errorText } from "@/lib/format";
import { useT } from "@/lib/i18n";

export function ExecuteSheet({ plugin, onClose }: { plugin: Plugin | null; onClose: () => void }) {
  const t = useT();
  const m = plugin?.manifest;
  const [config, setConfig] = useState<Record<string, unknown>>({});
  const [out, setOut] = useState<PluginOutput | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [forId, setForId] = useState<string | null>(null);
  if (plugin && forId !== plugin.id) {
    setForId(plugin.id);
    setConfig(schemaDefaults(plugin.manifest?.config_schema));
    setOut(null);
    setErr(null);
  }
  const missing = missingRequiredFields(m?.config_schema, config);
  const run = async () => {
    if (!plugin) return;
    setBusy(true);
    setErr(null);
    setOut(null);
    try {
      setOut(await ep.executePlugin(plugin.id, config));
    } catch (e) {
      setErr(errorText(e));
    }
    setBusy(false);
  };
  return (
    <Sheet open={!!plugin} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{t("pl.runName", { name: m?.name ?? "" })}</SheetTitle>
          <SheetDescription className="font-mono">{plugin?.id}</SheetDescription>
        </SheetHeader>
        <div className="space-y-5 px-4 pb-6">
          {!!m?.inputs?.length && (
            <p className="text-xs text-muted-foreground">
              {t("pl.standaloneNote", { ins: m.inputs.map((i) => i.name).join(", ") })}
            </p>
          )}
          <SchemaForm schema={m?.config_schema} value={config} onChange={setConfig} />
          <Button onClick={run} disabled={busy || missing.length > 0} className="w-full">
            {busy ? <Loader2 className="animate-spin" /> : <Play />} {t("pl.run")}
          </Button>
          {missing.length > 0 && <p className="text-xs text-sev-medium">{t("pl.requiredFields", { list: missing.join(", ") })}</p>}
          {err && <pre className="rounded-md border border-sev-critical/40 bg-sev-critical/10 p-2 text-xs whitespace-pre-wrap text-sev-critical">{err}</pre>}
          {out && (
            <div className="space-y-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">{t("pl.result")}</h4>
              <ResultView ui={m?.ui} output={out} />
            </div>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

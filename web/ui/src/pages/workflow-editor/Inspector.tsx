// Ispettore del nodo selezionato: nome, documentazione, porte, avvisi e form
// della configurazione.

import { AlertTriangle, BookOpen, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { SchemaForm } from "@/components/SchemaForm";
import { missingRequiredFields } from "@/features/schema/schema";
import type { Plugin } from "@/api/types";
import type { PluginNode } from "@/features/flow/convert";
import { useT } from "@/lib/i18n";
import { AGENT_ID } from "./helpers";
import { AgentModelNote, PolicyPreviewNote } from "./inspector-notes";

export function Inspector({
  node,
  plugin,
  onChange,
  onDelete,
  onDocs,
}: {
  node: PluginNode;
  plugin?: Plugin;
  onChange: (patch: Partial<PluginNode["data"]>) => void;
  onDelete: () => void;
  onDocs: () => void;
}) {
  const t = useT();
  const schema = plugin?.manifest?.config_schema;
  const missingCfg = missingRequiredFields(schema, node.data.config);
  const missingIn = node.data.missing ?? [];
  const nEx = plugin?.manifest?.examples?.length ?? 0;
  return (
    <div className="space-y-4 p-4">
      <div className="space-y-1.5">
        <label className="text-xs font-medium">{t("ins.nodeName")}</label>
        <Input value={node.data.name} onChange={(e) => onChange({ name: e.target.value })} />
        <div className="font-mono text-[11px] text-muted-foreground">{node.data.pluginId}</div>
      </div>
      {plugin?.manifest?.description && <p className="text-xs text-muted-foreground">{plugin.manifest.description}</p>}
      {plugin && (
        <button type="button" onClick={onDocs} className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
          <BookOpen className="size-3.5" /> {nEx > 0 ? t("ins.docsExamples", { n: nEx }) : t("ins.docs")}
        </button>
      )}
      {node.data.missingPlugin && (
        <div className="rounded-md border border-sev-critical/40 bg-sev-critical/10 p-2 text-xs text-sev-critical">
          {t("ins.pluginNotInstalled")}
        </div>
      )}
      {node.data.pluginId === AGENT_ID && <AgentModelNote config={node.data.config} />}
      {node.data.collects && (
        <div className="rounded-md border p-2 text-xs text-muted-foreground">
          <b className="text-foreground">{t("ins.collectsTitle")}</b> {t("ins.collectsDesc")}
        </div>
      )}
      <div className="grid grid-cols-2 gap-3 text-xs">
        <div>
          <div className="mb-1 font-medium">{t("ins.receives")}</div>
          {node.data.inputs.length ? (
            node.data.inputs.map((p) => (
              <div key={p.name} className="font-mono text-[11px]">
                {p.name}
                {p.required && <span className="text-sev-critical">*</span>} <span className="text-muted-foreground">·{p.type}</span>
              </div>
            ))
          ) : (
            <div className="text-muted-foreground">{t("ins.nothing")}</div>
          )}
        </div>
        <div>
          <div className="mb-1 font-medium">{t("ins.produces")}</div>
          {node.data.outputs.length ? (
            node.data.outputs.map((p) => (
              <div key={p.name} className="font-mono text-[11px]">
                {p.name} <span className="text-muted-foreground">·{p.type}</span>
              </div>
            ))
          ) : (
            <div className="text-muted-foreground">{t("ins.nothing")}</div>
          )}
        </div>
      </div>
      {missingIn.length > 0 && (
        <div className="flex gap-2 rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">
          <AlertTriangle className="size-4 shrink-0 text-sev-medium" />
          <span>
            {t("ins.inputUnlinkedPre")}<b>{missingIn.join(", ")}</b>{t("ins.inputUnlinkedPost")}
          </span>
        </div>
      )}
      {node.data.policy && <PolicyPreviewNote d={node.data.policy} />}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">{t("ins.config")}</h4>
          {missingCfg.length > 0 && <span className="text-[11px] text-sev-medium">{t("ins.missing", { fields: missingCfg.join(", ") })}</span>}
        </div>
        <SchemaForm schema={schema} value={node.data.config} onChange={(config) => onChange({ config })} />
      </div>
      <Button variant="outline" size="sm" className="w-full text-sev-critical hover:text-sev-critical" onClick={onDelete}>
        <Trash2 /> {t("ins.removeNode")}
      </Button>
    </div>
  );
}

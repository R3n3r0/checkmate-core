// Nodo del canvas: un plugin con le sue porte tipizzate. In testa la
// tipologia (icona e colore della finestra "Aggiungi nodo"), il nome e un
// riassunto della config; dopo un run, l'esito con durata e finding per
// gravità. Gli ingressi stanno a sinistra, le uscite a destra; gli ingressi
// facoltativi scollegati si raccolgono in "+ N ingressi" e ricompaiono
// durante un trascinamento compatibile. L'ID del plugin sta nel tooltip.

import { memo, useEffect, useState } from "react";
import { Handle, Position, useConnection, useUpdateNodeInternals, type NodeProps } from "@xyflow/react";
import { CheckCircle2, CircleSlash, Hourglass, Repeat, RotateCcw, Sigma, XCircle } from "lucide-react";
import type { PluginNode } from "./convert";
import { PARAMS_HANDLE } from "./layout";
import { categoryInfo } from "./catalog";
import { findingCounts, formatDuration, nonZero, totalDuration, visibleInputs } from "./nodeview";
import { NodeBadges } from "./plugin-node-view/node-badges";
import { InputPorts } from "./plugin-node-view/input-ports";
import { OutputPorts } from "./plugin-node-view/output-ports";
import { iconOf } from "@/features/plugins/PluginBadges";
import { SEVERITY_CLASSES, SEVERITY_KEY } from "@/lib/severity";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

const STATUS = {
  SUCCESS: { Icon: CheckCircle2, labelKey: "fnode.status.SUCCESS", cls: "text-emerald-500" },
  FAILED: { Icon: XCircle, labelKey: "fnode.status.FAILED", cls: "text-sev-critical" },
  SKIPPED: { Icon: CircleSlash, labelKey: "fnode.status.SKIPPED", cls: "text-muted-foreground" },
  WAITING: { Icon: Hourglass, labelKey: "fnode.status.WAITING", cls: "text-sev-medium" },
} as const;

function PluginNodeViewImpl({ id, data, selected }: NodeProps<PluginNode>) {
  const t = useT();
  // Tipo e lato della porta da cui parte il collegamento in corso, se c'è.
  const drag = useConnection((c) => {
    if (!c.inProgress) return null;
    const d = c.fromNode.data as PluginNode["data"];
    const side = c.fromHandle.type;
    const ports = side === "source" ? d.outputs : d.inputs;
    const t = ports?.find((p) => p.name === c.fromHandle.id)?.type;
    return t ? `${side}|${t}` : null;
  });
  const [dragSide, dragType] = drag ? drag.split("|") : [null, null];
  const [expanded, setExpanded] = useState(false);

  const run = data.run;
  const giri = run?.giri.length ?? 0;
  const missing = data.missing ?? [];
  const cat = categoryInfo(data.category);
  const Icon = iconOf(data.category);

  const connected = new Set(data.connectedIn ?? []);
  const { hidden } = visibleInputs(data.inputs, connected, { dragType: dragSide === "source" ? dragType : null });
  const shown = expanded ? data.inputs : data.inputs.filter((p) => !hidden.includes(p));

  // Le maniglie cambiano (ingressi raccolti o mostrati): React Flow deve
  // rimisurarle, altrimenti collegamenti e trascinamenti puntano al vuoto.
  const updateInternals = useUpdateNodeInternals();
  const fromParams = !!data.paramRefs?.length;
  const handleKey = shown.map((p) => p.name).join("|") + (fromParams ? "|p" : "");
  useEffect(() => {
    updateInternals(id);
  }, [id, handleKey, updateInternals]);

  const st = run ? STATUS[run.status as keyof typeof STATUS] : undefined;
  const dur = run ? formatDuration(totalDuration(run.giri)) : "";
  const counts = run ? findingCounts(run.giri) : null;
  const summary = data.summary;

  return (
    <div
      className={cn(
        "w-72 rounded-lg border bg-card text-card-foreground shadow-sm transition-[box-shadow,opacity]",
        run?.status === "SUCCESS" && "border-emerald-500/60",
        run?.status === "FAILED" && "border-sev-critical/70 shadow-sev-critical/20",
        run?.status === "SKIPPED" && "border-dashed opacity-60",
        data.missingPlugin && "border-dashed border-sev-critical/60",
        selected && "ring-2 ring-primary/70 ring-offset-1 ring-offset-background",
      )}
    >
      {/* Arrivo degli archi tratteggiati dal nodo Parametri: non si collega a mano. */}
      {fromParams && <Handle type="target" position={Position.Left} id={PARAMS_HANDLE} isConnectable={false} className="top-5! size-1.5! border-0! bg-primary/40!" />}
      <div className="space-y-0.5 border-b px-3 py-2" title={data.missingPlugin ? t("fnode.notInstalledSuffix", { id: data.pluginId }) : data.pluginId}>
        <div className="flex items-center gap-1.5 text-[11px]">
          <Icon className={cn("size-3.5 shrink-0", cat.color)} aria-hidden />
          <span className={cn("truncate font-medium", cat.color)}>{t(cat.labelKey)}</span>
          <NodeBadges missing={missing} policy={data.policy} noInput={data.noInput} paramRefs={data.paramRefs} st={st} dur={dur} error={run?.error} />
        </div>
        <div className="flex items-center gap-1.5 text-sm font-medium">
          <span className="truncate">{data.name}</span>
          {giri > 1 && (
            <span className="inline-flex shrink-0 items-center gap-0.5 rounded bg-primary/15 px-1 font-mono text-[10px] text-primary" title={t("fnode.runsTitle", { n: giri })}>
              <Repeat className="size-2.5" />×{giri}
            </span>
          )}
          {run?.reused && (
            <span className="inline-flex shrink-0 items-center gap-0.5 rounded border border-dashed px-1 text-[10px] font-normal text-muted-foreground" title={t("fnode.reusedTitle")}>
              <RotateCcw className="size-2.5" /> {t("fnode.reused")}
            </span>
          )}
          {data.collects && (
            <span className="inline-flex shrink-0 items-center rounded border px-1 text-[10px] text-muted-foreground" title={t("fnode.collectsTitle")}>
              <Sigma className="size-2.5" />
            </span>
          )}
        </div>
        {data.missingPlugin ? (
          <div className="truncate text-[11px] text-sev-critical">{t("fnode.pluginNotInstalled")}</div>
        ) : summary?.missing.length ? (
          <div className="truncate text-[11px] text-muted-foreground italic" title={t("fnode.toConfigure", { list: summary.missing.join(", ") })}>
            {t("fnode.notConfigured")}
          </div>
        ) : summary?.text ? (
          <div className="truncate font-mono text-[11px] text-muted-foreground" title={summary.text}>
            {summary.text}
          </div>
        ) : null}
        {counts && (
          <div className="flex items-center gap-2 pt-0.5 text-[10px] tabular-nums" aria-label={t("fnode.findingsAria")}>
            {nonZero(counts).length ? (
              nonZero(counts).map(([s, n]) => (
                <span key={s} className="inline-flex items-center gap-1" title={`${n} ${t(SEVERITY_KEY[s]).toLowerCase()}`}>
                  <span className={cn("size-1.5 rounded-full", SEVERITY_CLASSES[s].dot)} />
                  {n}
                </span>
              ))
            ) : (
              <span className="text-muted-foreground">{t("fnode.noFinding")}</span>
            )}
          </div>
        )}
      </div>
      <div className="grid grid-cols-2 gap-2 py-2">
        <InputPorts
          inputs={data.inputs}
          shown={shown}
          hidden={hidden}
          missing={missing}
          connected={data.connectedIn}
          dragSide={dragSide}
          dragType={dragType}
          expanded={expanded}
          onToggle={() => setExpanded(!expanded)}
        />
        <OutputPorts outputs={data.outputs} connected={data.connectedOut} dragSide={dragSide} dragType={dragType} />
      </div>
      {!data.inputs.length && !data.outputs.length && <div className="px-3 pb-2 text-[11px] text-muted-foreground">{t("fnode.noPort")}</div>}
    </div>
  );
}

export const PluginNodeView = memo(PluginNodeViewImpl);

// Nodo virtuale "Parametri": la sorgente dei valori che i nodi usano come
// {{params.x}}. Un'uscita per parametro, collegata con archi tratteggiati ai
// nodi che lo usano. Non si salva, non si cancella e non accetta
// collegamenti: i valori arrivano dal run o dal trigger (vedi layout.ts).

import { memo } from "react";
import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { Variable } from "lucide-react";
import type { WorkflowParam } from "@/api/types";
import { useT } from "@/lib/i18n";

export interface ParamsNodeData extends Record<string, unknown> {
  params: WorkflowParam[];
  /** Parametri usati da almeno un nodo. */
  used: string[];
}

export type ParamsNode = Node<ParamsNodeData, "params">;

function ParamsNodeViewImpl({ data }: NodeProps<ParamsNode>) {
  const t = useT();
  return (
    <div
      className="w-56 rounded-lg border border-dashed border-primary/60 bg-card/80 text-card-foreground shadow-sm"
      title={t("fparams.nodeTitle")}
    >
      <div className="flex items-center gap-1.5 border-b border-dashed px-3 py-2 text-[11px] font-medium text-primary">
        <Variable className="size-3.5" aria-hidden /> {t("fparams.title")}
      </div>
      <div className="space-y-1 py-2">
        {data.params.map((p) => (
          <div
            key={p.name}
            className="relative flex h-5 items-center justify-end pr-3 text-[11px]"
            title={`${p.title || p.name} · ${p.type === "list" ? t("fparams.typeList") : t("fparams.typeText")}${p.required ? t("fnode.required") : ""}${p.description ? `\n${p.description}` : ""}`}
          >
            <span className={data.used.includes(p.name) ? "truncate font-mono" : "truncate font-mono text-muted-foreground"}>
              {p.name}
              {p.required && <span className="text-sev-critical">*</span>}
            </span>
            <Handle type="source" position={Position.Right} id={p.name} isConnectable={false} className="border-background! bg-primary/50!" />
          </div>
        ))}
      </div>
    </div>
  );
}

export const ParamsNodeView = memo(ParamsNodeViewImpl);

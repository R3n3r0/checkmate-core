// Colonna delle uscite del nodo: una maniglia per porta, evidenziata quando
// il trascinamento in corso parte da un ingresso di tipo compatibile.

import { Handle, Position } from "@xyflow/react";
import type { Port } from "@/api/types";
import { isCompatible } from "../ports";
import { portLabel } from "../nodeview";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export function OutputPorts({ outputs, connected, dragSide, dragType }: { outputs: Port[]; connected?: string[]; dragSide: string | null; dragType: string | null }) {
  const t = useT();
  const wired = new Set(connected ?? []);
  const anyWired = wired.size > 0;
  return (
    <div className="space-y-1">
      {outputs.map((p) => {
        const hot = dragSide === "target" && isCompatible(p.type, dragType!);
        const cold = dragSide === "target" && !hot;
        const on = wired.has(p.name);
        return (
          <div
            key={p.name}
            className={cn(
              "relative flex h-5 items-center justify-end pr-3 text-[11px]",
              cold && "opacity-35",
              // Quando almeno un'uscita è collegata, le altre si attenuano: resta chiaro cosa esce davvero.
              !dragSide && anyWired && !on && "opacity-45",
            )}
            title={`${p.name}${t("fnode.portType", { type: p.type })}${on ? t("fnode.linkedF") : ""}${p.description ? `\n${p.description}` : ""}`}
          >
            <span className={cn("truncate", on && "font-medium text-foreground")}>{portLabel(p.name, outputs)}</span>
            <Handle type="source" position={Position.Right} id={p.name} className={cn("border-background!", hot ? "bg-primary! size-3!" : on ? "bg-primary! size-2.5!" : "bg-primary/70!")} />
          </div>
        );
      })}
    </div>
  );
}

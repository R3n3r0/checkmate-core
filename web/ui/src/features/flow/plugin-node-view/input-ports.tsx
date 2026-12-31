// Colonna degli ingressi del nodo: una maniglia per porta (evidenziata quando
// il trascinamento in corso è compatibile) e il bottone "+ N ingressi" che
// mostra o raccoglie gli ingressi facoltativi scollegati.

import { Handle, Position } from "@xyflow/react";
import { ChevronUp } from "lucide-react";
import type { Port } from "@/api/types";
import { isCompatible } from "../ports";
import { portLabel } from "../nodeview";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export function InputPorts({
  inputs,
  shown,
  hidden,
  missing,
  connected,
  dragSide,
  dragType,
  expanded,
  onToggle,
}: {
  inputs: Port[];
  shown: Port[];
  hidden: Port[];
  missing: string[];
  connected?: string[];
  dragSide: string | null;
  dragType: string | null;
  expanded: boolean;
  onToggle: () => void;
}) {
  const t = useT();
  const wired = new Set(connected ?? []);
  return (
    <div className="space-y-1">
      {shown.map((p) => {
        const hot = dragSide === "source" && isCompatible(dragType!, p.type);
        const cold = dragSide === "source" && !hot;
        const on = wired.has(p.name);
        return (
          <div
            key={p.name}
            className={cn("relative flex h-5 items-center pl-3 text-[11px]", cold && "opacity-35")}
            title={`${p.name}${t("fnode.portType", { type: p.type })}${p.required ? t("fnode.required") : ""}${on ? t("fnode.linked") : ""}${p.description ? `\n${p.description}` : ""}`}
          >
            <Handle
              type="target"
              position={Position.Left}
              id={p.name}
              className={cn("border-background!", hot ? "bg-primary! size-3!" : on ? "bg-primary! size-2.5!" : missing.includes(p.name) ? "bg-sev-medium!" : "bg-muted-foreground!")}
            />
            <span className={cn("truncate", on && "font-medium text-foreground")}>{portLabel(p.name, inputs)}</span>
            {p.required && <span className="text-sev-critical">*</span>}
          </div>
        );
      })}
      {hidden.length > 0 && !dragSide && (
        <button
          type="button"
          className="nodrag ml-2 inline-flex h-5 items-center gap-0.5 rounded px-1 text-[10px] text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
          onClick={(e) => {
            e.stopPropagation();
            onToggle();
          }}
          aria-expanded={expanded}
          title={expanded ? t("fnode.collapseOptional") : hidden.map((p) => p.name).join(", ")}
        >
          {expanded ? (
            <>
              <ChevronUp className="size-3" /> {t("fnode.lessInputs")}
            </>
          ) : hidden.length === 1 ? (
            t("fnode.moreInputs1", { n: hidden.length })
          ) : (
            t("fnode.moreInputsN", { n: hidden.length })
          )}
        </button>
      )}
    </div>
  );
}

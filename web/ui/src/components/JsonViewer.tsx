// Visualizzatore JSON ad albero, comprimibile. Niente dipendenze: le evidenze
// dei finding sono piccole e basta un rendering ricorsivo.

import { useState } from "react";
import { ChevronRight, Copy } from "lucide-react";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import { tr, useT } from "@/lib/i18n";

function Scalar({ v }: { v: unknown }) {
  if (v === null) return <span className="text-muted-foreground">null</span>;
  if (typeof v === "string") return <span className="text-emerald-500 break-all">"{v}"</span>;
  if (typeof v === "number") return <span className="text-sev-low">{v}</span>;
  if (typeof v === "boolean") return <span className="text-sev-medium">{String(v)}</span>;
  return <span>{String(v)}</span>;
}

function NodeView({ name, v, depth }: { name?: string; v: unknown; depth: number }) {
  const t = useT();
  const isObj = v !== null && typeof v === "object";
  const [open, setOpen] = useState(depth < 2);
  const label = name !== undefined ? <span className="text-sky-400/90 dark:text-sky-300/90">{name}: </span> : null;
  if (!isObj) {
    return (
      <div className="pl-4">
        {label}
        <Scalar v={v} />
      </div>
    );
  }
  const entries: [string, unknown][] = Array.isArray(v) ? v.map((x, i) => [String(i), x]) : Object.entries(v as Record<string, unknown>);
  const br = Array.isArray(v) ? ["[", "]"] : ["{", "}"];
  return (
    <div className={depth ? "pl-4" : ""}>
      <button type="button" className="inline-flex items-center gap-0.5 -ml-4 hover:text-foreground" onClick={() => setOpen(!open)}>
        <ChevronRight className={cn("size-3.5 transition-transform", open && "rotate-90")} />
        {label}
        <span className="text-muted-foreground">
          {br[0]}
          {!open && <span> {entries.length} {Array.isArray(v) ? t("rd.items") : t("rd.fields")} {br[1]}</span>}
        </span>
      </button>
      {open && (
        <>
          {entries.map(([k, x]) => (
            <NodeView key={k} name={Array.isArray(v) ? undefined : k} v={x} depth={depth + 1} />
          ))}
          <div className="text-muted-foreground">{br[1]}</div>
        </>
      )}
    </div>
  );
}

export function JsonViewer({ value, className }: { value: unknown; className?: string }) {
  const t = useT();
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(value, null, 2));
      toast.success(tr("rd.jsonCopied"));
    } catch {
      toast.error(tr("rd.copyFailed"));
    }
  };
  return (
    <div className={cn("relative rounded-md border bg-muted/40 p-3 pl-6 font-mono text-xs leading-relaxed overflow-auto", className)}>
      <button
        type="button"
        onClick={copy}
        title={t("rd.copy")}
        className="absolute top-2 right-2 rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
      >
        <Copy className="size-3.5" />
      </button>
      <NodeView v={value} depth={0} />
    </div>
  );
}

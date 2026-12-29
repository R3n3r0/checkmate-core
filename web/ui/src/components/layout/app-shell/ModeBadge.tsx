// Badge di stato dell'API: "live" quando raggiungibile, "demo" cliccabile per
// riprovare la connessione quando si usano i dati di esempio.

import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { probe, useMode } from "@/api/mode";

export function ModeBadge() {
  const mode = useMode();
  const qc = useQueryClient();
  if (mode === "probing") return <span className="text-xs text-muted-foreground">connessione…</span>;
  if (mode === "live") {
    return (
      <span className="hidden items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[11px] text-muted-foreground sm:inline-flex">
        <span className="size-1.5 rounded-full bg-emerald-500 shadow-[0_0_6px] shadow-emerald-500" />
        live
      </span>
    );
  }
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          onClick={async () => {
            const m = await probe();
            void qc.invalidateQueries();
            toast[m === "live" ? "success" : "info"](m === "live" ? "Connesso all'API" : "API ancora non raggiungibile");
          }}
          className="inline-flex items-center gap-1.5 rounded-full border border-sev-medium/40 bg-sev-medium/10 px-2.5 py-1 font-mono text-[11px] font-medium text-sev-medium"
        >
          <span className="size-1.5 animate-pulse rounded-full bg-sev-medium" />
          demo
        </button>
      </TooltipTrigger>
      <TooltipContent>API non raggiungibile: dati di esempio. Clic per riprovare.</TooltipContent>
    </Tooltip>
  );
}

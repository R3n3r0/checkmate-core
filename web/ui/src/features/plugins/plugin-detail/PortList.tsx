// Elenco delle porte (riceve/produce) di un plugin.

import type { Port } from "@/api/types";
import { cn } from "@/lib/utils";

export function PortList({ title, ports, out }: { title: string; ports: Port[]; out?: boolean }) {
  return (
    <div className="rounded-md border p-2.5">
      <div className="mb-1.5 text-xs font-medium">{title}</div>
      {ports.length ? (
        <ul className="space-y-1.5">
          {ports.map((pt) => (
            <li key={pt.name} className="text-xs">
              <span className={cn("rounded px-1 font-mono text-[11px]", out ? "bg-primary/10 text-primary" : "bg-muted")}>
                {pt.name}
                {pt.required && <span className="text-sev-critical">*</span>}:{pt.type}
              </span>
              {pt.description && <div className="mt-0.5 text-muted-foreground">{pt.description}</div>}
            </li>
          ))}
        </ul>
      ) : (
        <div className="text-xs text-muted-foreground">niente</div>
      )}
    </div>
  );
}

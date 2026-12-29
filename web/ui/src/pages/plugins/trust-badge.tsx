// Badge di fiducia della card plugin: il registry oggi non espone trust e
// firma, se mancano lo si dice invece di indovinare. Un .so è comunque
// caricabile solo se fidato.

import { ShieldCheck, ShieldOff } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { Plugin } from "@/api/types";

export function TrustBadge({ p }: { p: Plugin }) {
  if (p.runtime === "builtin") {
    return (
      <Badge variant="outline" className="gap-1 text-emerald-500">
        <ShieldCheck className="size-3" /> integrato nell'host
      </Badge>
    );
  }
  if (p.signed === undefined && p.trust === undefined) {
    return p.runtime === "so" ? (
      <Badge variant="outline" className="gap-1 text-emerald-500">
        <ShieldCheck className="size-3" /> fidato (.so)
      </Badge>
    ) : (
      <Badge variant="outline" className="text-muted-foreground">
        fiducia n/d
      </Badge>
    );
  }
  return p.signed ? (
    <Badge variant="outline" className="gap-1 text-emerald-500">
      <ShieldCheck className="size-3" /> firmato
    </Badge>
  ) : (
    <Badge variant="outline" className="gap-1 text-sev-medium">
      <ShieldOff className="size-3" /> {p.trust === "trusted" ? "fidato, non firmato" : "non firmato"}
    </Badge>
  );
}

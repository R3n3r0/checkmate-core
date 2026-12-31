// Badge di fiducia della card plugin: il registry oggi non espone trust e
// firma, se mancano lo si dice invece di indovinare. Un .so è comunque
// caricabile solo se fidato.

import { ShieldCheck, ShieldOff } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { Plugin } from "@/api/types";
import { useT } from "@/lib/i18n";

export function TrustBadge({ p }: { p: Plugin }) {
  const t = useT();
  if (p.runtime === "builtin") {
    return (
      <Badge variant="outline" className="gap-1 text-emerald-500">
        <ShieldCheck className="size-3" /> {t("pl.builtinHost")}
      </Badge>
    );
  }
  if (p.signed === undefined && p.trust === undefined) {
    return p.runtime === "so" ? (
      <Badge variant="outline" className="gap-1 text-emerald-500">
        <ShieldCheck className="size-3" /> {t("pl.trustedSo")}
      </Badge>
    ) : (
      <Badge variant="outline" className="text-muted-foreground">
        {t("pl.trustNa")}
      </Badge>
    );
  }
  return p.signed ? (
    <Badge variant="outline" className="gap-1 text-emerald-500">
      <ShieldCheck className="size-3" /> {t("pl.signed")}
    </Badge>
  ) : (
    <Badge variant="outline" className="gap-1 text-sev-medium">
      <ShieldOff className="size-3" /> {p.trust === "trusted" ? t("pl.trustedUnsigned") : t("pl.unsigned")}
    </Badge>
  );
}

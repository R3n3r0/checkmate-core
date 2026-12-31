// Scheda di un plugin nel registry: manifest, badge di runtime/fiducia,
// ingressi/uscite e le azioni (dettagli, esecuzione, disinstallazione).

import { BookOpen, KeyRound, Play, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import type { Plugin } from "@/api/types";
import type { Permissions } from "@/lib/permissions";
import type { Mode } from "@/api/mode";
import { TrustBadge } from "./trust-badge";
import { useT } from "@/lib/i18n";

export function PluginCard({
  p,
  perms,
  mode,
  writeDenied,
  manageDenied,
  onDetail,
  onCaps,
  onExec,
  onRemove,
}: {
  p: Plugin;
  perms: Permissions;
  mode: Mode;
  writeDenied: string | undefined;
  manageDenied: string | undefined;
  onDetail: () => void;
  onCaps: () => void;
  onExec: () => void;
  onRemove: () => void;
}) {
  const t = useT();
  const m = p.manifest;
  return (
    <Card className="gap-3 py-4">
      <CardHeader className="px-4">
        <div className="flex items-start gap-2">
          <div className="min-w-0 flex-1">
            <CardTitle className="flex items-center gap-2 text-sm">
              <button type="button" className="truncate text-left hover:text-primary hover:underline" onClick={onDetail} title={t("add.docsExamplesTip")}>
                {m?.name ?? p.name}
              </button>
              <span className="font-mono text-xs font-normal text-muted-foreground">v{m?.version ?? "?"}</span>
            </CardTitle>
            <CardDescription className="font-mono text-[11px]">{p.id}</CardDescription>
          </div>
        </div>
        <div className="flex flex-wrap gap-1.5 pt-1">
          {m?.category && <Badge variant="secondary">{m.category}</Badge>}
          <Badge variant="outline">{p.runtime}</Badge>
          <TrustBadge p={p} />
          {p.rootfs && <Badge variant="outline">rootfs: {p.rootfs}</Badge>}
          {m?.collects && <Badge variant="outline">{t("add.collects")}</Badge>}
        </div>
      </CardHeader>
      <CardContent className="flex-1 space-y-2 px-4 text-xs">
        {m?.description && <p className="text-muted-foreground">{m.description}</p>}
        <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
          <div>
            <div className="mb-0.5 font-sans text-[10px] uppercase tracking-wider text-muted-foreground">in</div>
            {(m?.inputs ?? []).map((i) => (
              <div key={i.name}>
                {i.name}
                {i.required && <span className="text-sev-critical">*</span>} <span className="text-muted-foreground">·{i.type}</span>
              </div>
            ))}
            {!m?.inputs?.length && <span className="text-muted-foreground">—</span>}
          </div>
          <div>
            <div className="mb-0.5 font-sans text-[10px] uppercase tracking-wider text-muted-foreground">out</div>
            {(m?.outputs ?? []).map((o) => (
              <div key={o.name}>
                {o.name} <span className="text-muted-foreground">·{o.type}</span>
              </div>
            ))}
            {!m?.outputs?.length && <span className="text-muted-foreground">—</span>}
          </div>
        </div>
        {!!m?.requires?.length && (
          <p className="text-[11px] text-muted-foreground">
            {t("add.requires", { list: "" })}<span className="font-mono">{m.requires.join(", ")}</span>
          </p>
        )}
        {!!m?.capabilities?.length && (
          <button type="button" className="flex items-center gap-1 text-left text-[11px] text-sev-medium hover:underline" onClick={onCaps}>
            <KeyRound className="size-3" /> {t("pl.asks")} <span className="font-mono">{m.capabilities.join(", ")}</span>
          </button>
        )}
      </CardContent>
      <CardFooter className="gap-2 px-4">
        <Button size="sm" variant="outline" onClick={onDetail}>
          <BookOpen /> {t("pl.details")}
        </Button>
        <span title={writeDenied}>
          <Button size="sm" variant="outline" disabled={!perms.write} onClick={onExec}>
            <Play /> {t("pl.run")}
          </Button>
        </span>
        {/* Un nodo built-in (l'agente) fa parte dell'host: non si disinstalla. */}
        {perms.write && p.runtime !== "builtin" && (
          <span className="ml-auto" title={manageDenied}>
            <Button size="sm" variant="ghost" className="text-muted-foreground hover:text-sev-critical" disabled={mode === "demo" || !perms.managePlugins} onClick={onRemove}>
              <Trash2 /> {t("pl.uninstall")}
            </Button>
          </span>
        )}
      </CardFooter>
    </Card>
  );
}

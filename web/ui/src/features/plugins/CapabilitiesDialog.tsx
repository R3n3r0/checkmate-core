// Capability Linux di un plugin installato: quelle che il manifest chiede,
// quelle concesse (da chi, quando) e, per l'amministratore, la concessione.
// Il server accetta solo quelle chieste dal manifest e concedibili
// (CAP_NET_BIND_SERVICE, CAP_NET_RAW), solo a un plugin subprocess con un
// rootfs, e ricarica il plugin: qui si mostra ciò che il server dirà.

import { useState } from "react";
import { Loader2, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ErrorState, RowsSkeleton } from "@/components/states";
import { useApiMutation, usePermissions, usePluginCapabilities } from "@/hooks/api";
import { denyReasonKey } from "@/lib/permissions";
import { formatDate } from "@/lib/format";
import * as ep from "@/api/endpoints";
import type { PluginCapabilities } from "@/api/types";
import { tr, useT } from "@/lib/i18n";

const SPIEGAZIONE: Record<string, string> = {
  CAP_NET_BIND_SERVICE: "pld.capBind",
  CAP_NET_RAW: "pld.capRaw",
};

function Modulo({ st, pluginId, onDone }: { st: PluginCapabilities; pluginId: string; onDone: () => void }) {
  const t = useT();
  const perms = usePermissions();
  const deniedKey = denyReasonKey(perms, "managePlugins");
  const denied = deniedKey ? t(deniedKey) : undefined;
  const [scelte, setScelte] = useState<string[]>(st.granted);
  const salva = useApiMutation((g: string[]) => ep.grantPluginCapabilities(pluginId, g), {
    invalidate: ["plugin-capabilities", "plugins"],
    success: (r) => (r.granted.length ? tr("pld.capGranted", { list: r.granted.join(", ") }) : tr("pld.capRevoked")),
  });
  const modificabile = perms.managePlugins && st.grantable;
  const cambiate = scelte.slice().sort().join(",") !== st.granted.slice().sort().join(",");
  return (
    <>
      <div className="space-y-3 text-sm">
        {!st.requested.length ? (
          <p className="text-muted-foreground">{t("pld.noCaps")}</p>
        ) : (
          st.requested.map((c) => (
            <div key={c} className="flex items-start gap-2">
              <Checkbox
                id={`cap-${c}`}
                checked={scelte.includes(c)}
                disabled={!modificabile}
                onCheckedChange={(v) => setScelte(v ? [...scelte, c] : scelte.filter((x) => x !== c))}
              />
              <Label htmlFor={`cap-${c}`} className="flex flex-col items-start gap-0.5">
                <span className="font-mono text-xs">{c}</span>
                <span className="text-xs font-normal text-muted-foreground">{SPIEGAZIONE[c] ? t(SPIEGAZIONE[c]) : t("pld.capGrantable")}</span>
              </Label>
            </div>
          ))
        )}
        {!st.grantable && st.reason && <p className="text-xs text-muted-foreground">{t("pld.cantGrant", { reason: st.reason })}</p>}
        {st.granted.length > 0 && (
          <p className="text-xs text-muted-foreground">
            {t("pld.grantedBy", { by: st.granted_by || "—", when: st.granted_at ? t("pld.grantedWhen", { date: formatDate(st.granted_at) }) : "" })}
          </p>
        )}
        {modificabile && st.requested.length > 0 && (
          <p className="flex items-start gap-1.5 rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">
            <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-sev-medium" />
            {t("pld.capWarning")}
          </p>
        )}
      </div>
      <DialogFooter>
        <Button variant="ghost" onClick={onDone}>
          {t("rp.close")}
        </Button>
        {st.requested.length > 0 && (
          <span title={denied ?? (!st.grantable ? st.reason : undefined)}>
            <Button disabled={!modificabile || !cambiate || salva.isPending} onClick={() => salva.mutate(scelte, { onSuccess: onDone })}>
              {salva.isPending && <Loader2 className="animate-spin" />} {scelte.length ? t("pld.grant") : t("pld.revokeAll")}
            </Button>
          </span>
        )}
      </DialogFooter>
    </>
  );
}

export function CapabilitiesDialog({ pluginId, onClose }: { pluginId: string | null; onClose: () => void }) {
  const t = useT();
  const q = usePluginCapabilities(pluginId);
  return (
    <Dialog open={pluginId != null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("pld.capTitle", { id: pluginId ?? "" })}</DialogTitle>
          <DialogDescription>{t("pld.capDesc")}</DialogDescription>
        </DialogHeader>
        {q.error ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        ) : !q.data || !pluginId ? (
          <RowsSkeleton rows={2} />
        ) : (
          <Modulo key={q.data.granted.join(",")} st={q.data} pluginId={pluginId} onDone={onClose} />
        )}
      </DialogContent>
    </Dialog>
  );
}

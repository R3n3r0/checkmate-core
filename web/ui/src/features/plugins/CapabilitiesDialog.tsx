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
import { denyReason } from "@/lib/permissions";
import { formatDate } from "@/lib/format";
import * as ep from "@/api/endpoints";
import type { PluginCapabilities } from "@/api/types";

const SPIEGAZIONE: Record<string, string> = {
  CAP_NET_BIND_SERVICE: "ascoltare su una porta sotto la 1024 (es. 137 per NBNS)",
  CAP_NET_RAW: "aprire socket raw (ICMP, ARP, pacchetti costruiti a mano)",
};

function Modulo({ st, pluginId, onDone }: { st: PluginCapabilities; pluginId: string; onDone: () => void }) {
  const perms = usePermissions();
  const denied = denyReason(perms, "managePlugins");
  const [scelte, setScelte] = useState<string[]>(st.granted);
  const salva = useApiMutation((g: string[]) => ep.grantPluginCapabilities(pluginId, g), {
    invalidate: ["plugin-capabilities", "plugins"],
    success: (r) => (r.granted.length ? `Capability concesse: ${r.granted.join(", ")}` : "Capability revocate"),
  });
  const modificabile = perms.managePlugins && st.grantable;
  const cambiate = scelte.slice().sort().join(",") !== st.granted.slice().sort().join(",");
  return (
    <>
      <div className="space-y-3 text-sm">
        {!st.requested.length ? (
          <p className="text-muted-foreground">Il plugin non chiede capability: gira come gli altri, senza privilegi.</p>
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
                <span className="text-xs font-normal text-muted-foreground">{SPIEGAZIONE[c] ?? "capability concedibile"}</span>
              </Label>
            </div>
          ))
        )}
        {!st.grantable && st.reason && <p className="text-xs text-muted-foreground">Non si possono concedere: {st.reason}.</p>}
        {st.granted.length > 0 && (
          <p className="text-xs text-muted-foreground">
            Concesse da {st.granted_by || "—"}
            {st.granted_at ? ` il ${formatDate(st.granted_at)}` : ""}. Valgono solo per questo binario: una reinstallazione le azzera.
          </p>
        )}
        {modificabile && st.requested.length > 0 && (
          <p className="flex items-start gap-1.5 rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">
            <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-sev-medium" />
            Il plugin le riceverà a ogni avvio, nel suo rootfs, come utente non privilegiato. Concedile solo a codice di cui ti fidi: il container deve averle (cap_add).
          </p>
        )}
      </div>
      <DialogFooter>
        <Button variant="ghost" onClick={onDone}>
          Chiudi
        </Button>
        {st.requested.length > 0 && (
          <span title={denied ?? (!st.grantable ? st.reason : undefined)}>
            <Button disabled={!modificabile || !cambiate || salva.isPending} onClick={() => salva.mutate(scelte, { onSuccess: onDone })}>
              {salva.isPending && <Loader2 className="animate-spin" />} {scelte.length ? "Concedi" : "Revoca tutte"}
            </Button>
          </span>
        )}
      </DialogFooter>
    </>
  );
}

export function CapabilitiesDialog({ pluginId, onClose }: { pluginId: string | null; onClose: () => void }) {
  const q = usePluginCapabilities(pluginId);
  return (
    <Dialog open={pluginId != null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Capability di {pluginId}</DialogTitle>
          <DialogDescription>Privilegi di rete che il plugin chiede nel manifest. Li riceve solo se un amministratore li concede.</DialogDescription>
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

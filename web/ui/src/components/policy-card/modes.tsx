import { useState } from "react";
import { Gauge, Plus, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ErrorState } from "@/components/states";
import { useApiMutation, useApiQuery } from "@/hooks/api";
import { api } from "@/api/client";
import { timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import { modeRows, newModeTeam, offeredModes, TARGET_MODES, targetModeLabel, type TargetMode, type TeamTargetMode } from "@/lib/policy";
import { listModes } from "./api";

export function Modes() {
  const q = useApiQuery(["policy-modes"], listModes);
  const [team, setTeam] = useState("");
  const [mode, setMode] = useState<TargetMode>("registra");
  const put = useApiMutation(
    ({ team, mode }: { team: string; mode: TargetMode }) =>
      api<TeamTargetMode>(`/api/admin/policy/modes/${encodeURIComponent(team)}`, { method: "PUT", json: { mode } }),
    { invalidate: ["policy-modes", "policy"], success: (r) => `${r.team === "*" ? "Tutti i team" : `Team ${r.team}`}: ${targetModeLabel(r.mode)}` },
  );
  const remove = useApiMutation((team: string) => api<void>(`/api/admin/policy/modes/${encodeURIComponent(team)}`, { method: "DELETE" }), {
    invalidate: ["policy-modes", "policy"],
    success: "Modalità tolta",
  });

  const applica = q.data?.applica ?? false;
  const modes = offeredModes(applica);
  const rows = modeRows(q.data?.items, applica);
  const added = team.trim() ? newModeTeam(team, rows) : null;
  const star = rows[0];

  return (
    <section className="space-y-3">
      <h4 className="flex items-center gap-2 text-sm font-medium">
        <Gauge className="size-4" /> Modalità per team
      </h4>
      <ul className="space-y-0.5 text-xs text-muted-foreground">
        {modes.map((m) => (
          <li key={m.value}>
            <span className="font-medium text-foreground">{m.label}</span>: {m.hint}
          </li>
        ))}
        {applica ? (
          <li>
            Conviene partire da <span className="font-medium text-foreground">solo registra</span>: guardi nei run cosa verrebbe negato e nel log a quali host i plugin si collegano davvero (anche le API fisse e i resolver scelti nella config, che vanno negli ambiti), completi gli ambiti e poi passi ad applica.
          </li>
        ) : (
          <li>
            <span className="font-medium text-foreground">applica</span> è spento su questo server;
            <span className="font-medium text-foreground">solo registra</span> mostra nei run cosa verrebbe negato.
          </li>
        )}
      </ul>

      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !q.data ? (
        <div className="text-sm text-muted-foreground">caricamento…</div>
      ) : (
        <ul className="divide-y rounded-md border text-sm">
          {rows.map((r) => (
            <li key={r.team} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
              <span className="min-w-28 font-medium">
                {r.team === "*" ? (
                  <span title="La modalità dei team che non ne hanno una propria">
                    tutti i team <span className="font-mono text-xs text-muted-foreground">*</span>
                  </span>
                ) : (
                  <span className="font-mono">{r.team}</span>
                )}
              </span>
              <ModeChoice
                modes={modes}
                value={r.mode}
                disabled={put.isPending}
                label={r.team === "*" ? "tutti i team" : `il team ${r.team}`}
                onChange={(m) => {
                  if (m !== r.mode || !r.saved) put.mutate({ team: r.team, mode: m });
                }}
              />
              {r.unknown && (
                <span className="text-[11px] text-sev-medium" title={r.unknown === "applica" ? "Applica è spento su questo server: il server lo tratta come «solo registra»" : "Valore scritto a mano nel DB: il server lo tratta come «solo registra»"}>
                  nel DB «{r.unknown}»
                </span>
              )}
              {r.team === "*" && !r.saved && <span className="text-xs text-muted-foreground">non impostata: vale off</span>}
              <span className="ml-auto flex items-center gap-1">
                {r.updated_at && (
                  <span className="mr-2 text-xs text-muted-foreground" title={r.updated_by ? `da ${r.updated_by}` : undefined}>
                    modificata {timeAgo(r.updated_at)}
                  </span>
                )}
                {r.saved && (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={remove.isPending}
                    onClick={() => remove.mutate(r.team)}
                    aria-label={r.team === "*" ? "Togli la modalità di tutti i team" : `Togli la modalità del team ${r.team}`}
                    title={r.team === "*" ? "I team senza una modalità propria tornano a off" : `Il team ${r.team} torna alla modalità di tutti i team (${targetModeLabel(star.mode)})`}
                  >
                    <Trash2 /> Togli
                  </Button>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}

      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={async (e) => {
          e.preventDefault();
          if (!added || "error" in added) return;
          const ok = await put.mutateAsync({ team: added.team, mode }).catch(() => null);
          if (ok) setTeam("");
        }}
      >
        <div className="space-y-1">
          <Label htmlFor="mode-team">Team con una modalità propria</Label>
          <Input id="mode-team" value={team} onChange={(e) => setTeam(e.target.value)} placeholder="web" className="w-44 font-mono" />
        </div>
        <ModeChoice modes={modes} value={mode} onChange={setMode} label="il team nuovo" />
        <Button type="submit" size="sm" variant="outline" disabled={put.isPending || !added || "error" in added}>
          <Plus /> Aggiungi
        </Button>
        {added && "error" in added && <span className="text-xs text-muted-foreground">{added.error}</span>}
      </form>
    </section>
  );
}

/** off / solo registra (/ applica, se disponibile) come bottoni a scelta singola. */
function ModeChoice({
  modes,
  value,
  onChange,
  label,
  disabled,
}: {
  modes: typeof TARGET_MODES;
  value: TargetMode;
  onChange: (m: TargetMode) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <div role="radiogroup" aria-label={`Modalità per ${label}`} className="inline-flex rounded-md border p-0.5">
      {modes.map((m) => {
        const on = value === m.value;
        return (
          <button
            key={m.value}
            type="button"
            role="radio"
            aria-checked={on}
            disabled={disabled}
            onClick={() => onChange(m.value)}
            title={m.hint}
            className={cn(
              "rounded px-2 py-0.5 text-xs disabled:opacity-50",
              on ? (m.value === "applica" ? "bg-sev-critical/15 text-sev-critical" : m.value === "registra" ? "bg-sev-medium/15 text-sev-medium" : "bg-muted text-foreground") : "text-muted-foreground hover:bg-accent",
            )}
          >
            {m.label}
          </button>
        );
      })}
    </div>
  );
}

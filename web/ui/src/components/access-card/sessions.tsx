import { LogOut } from "lucide-react";
import { ErrorState } from "@/components/states";
import { useApiMutation, useApiQuery, useSession } from "@/hooks/api";
import { api } from "@/api/client";
import { listSessions } from "./api";
import { SessionRow } from "./session-row";

/** Sezione "Sessioni SSO aperte": lista con chiusura singola o per persona. */
export function Sessions() {
  const s = useSession();
  const me = s.data?.status === "ok" ? s.data.me : undefined;
  const sso = me?.auth === "oidc" || me?.auth === "token";
  const q = useApiQuery(["sso-sessions"], listSessions, { enabled: sso, retry: false });
  const close = useApiMutation(
    ({ id, all }: { id: number; all: boolean }) => api<{ closed: number }>(`/api/admin/sessions/${id}${all ? "?all=1" : ""}`, { method: "DELETE" }),
    { invalidate: ["sso-sessions"], success: (r) => (r.closed === 1 ? "Sessione chiusa" : `${r.closed} sessioni chiuse`) },
  );
  // Senza SSO il server risponde 404: la sezione non serve.
  if (!sso || (q.isError && /404|SSO non configurato/.test(String(q.error)))) return null;

  return (
    <section className="space-y-3">
      <h4 className="flex items-center gap-2 text-sm font-medium">
        <LogOut className="size-4" /> Sessioni SSO aperte
      </h4>
      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !q.data ? (
        <div className="text-sm text-muted-foreground">caricamento…</div>
      ) : q.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nessuna sessione aperta.</p>
      ) : (
        <ul className="divide-y rounded-md border text-sm">
          {q.data.map((x) => (
            <SessionRow key={x.id} x={x} closing={close.isPending} onClose={(arg) => close.mutate(arg)} />
          ))}
        </ul>
      )}
    </section>
  );
}

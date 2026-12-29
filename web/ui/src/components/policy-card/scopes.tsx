import { useState } from "react";
import { Crosshair, Pencil, Plus, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { ErrorState } from "@/components/states";
import { useApiMutation, useApiQuery } from "@/hooks/api";
import { api } from "@/api/client";
import { timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import {
  EMPTY_SCOPE_FORM,
  isScope,
  requestFromScopeForm,
  scopeChips,
  scopeFormFromRule,
  withEnabled,
  type PolicyRule,
  type PolicyRuleRequest,
} from "@/lib/policy";
import { listRules } from "./api";
import { PolicyChips } from "./chips";
import { ScopeFormView } from "./scope-form";

export function Scopes() {
  const q = useApiQuery(["policy-rules"], listRules);
  // null: form chiuso; 0: ambito nuovo; altrimenti l'ID della riga in modifica.
  const [editing, setEditing] = useState<number | null>(null);
  const save = useApiMutation(
    ({ id, req }: { id: number; req: PolicyRuleRequest }) =>
      id ? api<PolicyRule>(`/api/admin/policy/rules/${id}`, { method: "PUT", json: req }) : api<PolicyRule>("/api/admin/policy/rules", { method: "POST", json: req }),
    { invalidate: ["policy-rules", "policy"], success: (r) => `Ambito salvato: ${r.name}` },
  );
  const toggle = useApiMutation(
    (r: PolicyRule) => api<PolicyRule>(`/api/admin/policy/rules/${r.db_id}`, { method: "PUT", json: withEnabled(r, !r.enabled) }),
    { invalidate: ["policy-rules", "policy"], success: (r) => (r.enabled ? `Ambito attivato: ${r.name}` : `Ambito disattivato: ${r.name}`) },
  );
  const remove = useApiMutation((id: number) => api<void>(`/api/admin/policy/rules/${id}`, { method: "DELETE" }), {
    invalidate: ["policy-rules", "policy"],
    success: "Ambito eliminato",
  });

  const scopes = (q.data ?? []).filter(isScope);
  const current = editing ? scopes.find((r) => r.db_id === editing) : undefined;

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h4 className="flex items-center gap-2 text-sm font-medium">
          <Crosshair className="size-4" /> Ambiti autorizzati
        </h4>
        {editing == null && (
          <Button size="sm" variant="outline" onClick={() => setEditing(0)}>
            <Plus /> Nuovo ambito
          </Button>
        )}
      </div>
      <p className="text-xs text-muted-foreground">
        I bersagli che i nodi di rete privata (net:private) di un team possono raggiungere: host esatti, sottodomini (*.esempio.it, non esempio.it), IP e reti fino a /16. Un ambito di «*»
        vale per tutti i team. Si confrontano i bersagli scritti nella config e negli ingressi, senza DNS; i workflow comuni restano fuori.
      </p>

      {editing != null && (
        <ScopeFormView
          key={editing}
          initial={current ? scopeFormFromRule(current) : EMPTY_SCOPE_FORM}
          isNew={!editing}
          pending={save.isPending}
          onCancel={() => setEditing(null)}
          onSubmit={async (f) => {
            const ok = await save.mutateAsync({ id: editing, req: requestFromScopeForm(f) }).catch(() => null);
            if (ok) setEditing(null);
          }}
        />
      )}

      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !q.data ? (
        <div className="text-sm text-muted-foreground">caricamento…</div>
      ) : scopes.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nessun ambito: con un team in «solo registra», ogni bersaglio dei suoi nodi di rete privata risulta fuori ambito.</p>
      ) : (
        <ul className="divide-y rounded-md border text-sm">
          {scopes.map((r) => (
            <li key={r.id} className={cn("flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2", !r.enabled && "opacity-60")}>
              <span className="font-medium" title={r.description || undefined}>
                {r.name}
              </span>
              <PolicyChips chips={scopeChips(r)} />
              <span className="ml-auto flex items-center gap-1">
                {r.updated_at && (
                  <span className="mr-2 text-xs text-muted-foreground" title={r.updated_by ? `da ${r.updated_by}` : undefined}>
                    modificato {timeAgo(r.updated_at)}
                  </span>
                )}
                <Switch
                  size="sm"
                  checked={r.enabled}
                  disabled={toggle.isPending}
                  onCheckedChange={() => toggle.mutate(r)}
                  aria-label={r.enabled ? `Disattiva ${r.name}` : `Attiva ${r.name}`}
                  title={r.enabled ? "Attivo: disattivalo per toglierlo dagli ambiti senza cancellarlo" : "Disattivato"}
                />
                <Button variant="ghost" size="sm" disabled={editing != null} onClick={() => setEditing(r.db_id ?? null)} aria-label={`Modifica ${r.name}`}>
                  <Pencil /> Modifica
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={remove.isPending}
                  onClick={() => {
                    if (r.db_id) remove.mutate(r.db_id);
                  }}
                  aria-label={`Elimina ${r.name}`}
                >
                  <Trash2 /> Elimina
                </Button>
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

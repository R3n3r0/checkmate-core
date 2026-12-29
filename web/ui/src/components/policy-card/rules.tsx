import { useState } from "react";
import { Pencil, Plus, ShieldBan, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { ErrorState } from "@/components/states";
import { useApiMutation, useApiQuery } from "@/hooks/api";
import { api } from "@/api/client";
import { timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import {
  EMPTY_RULE_FORM,
  formFromRule,
  isScope,
  requestFromForm,
  ruleChips,
  withEnabled,
  type PolicyRule,
  type PolicyRuleRequest,
} from "@/lib/policy";
import { listRules } from "./api";
import { PolicyChips } from "./chips";
import { RuleForm } from "./rule-form";

export function Rules() {
  const q = useApiQuery(["policy-rules"], listRules);
  // null: form chiuso; 0: regola nuova; altrimenti l'ID della riga in modifica.
  const [editing, setEditing] = useState<number | null>(null);
  const save = useApiMutation(
    ({ id, req }: { id: number; req: PolicyRuleRequest }) =>
      id ? api<PolicyRule>(`/api/admin/policy/rules/${id}`, { method: "PUT", json: req }) : api<PolicyRule>("/api/admin/policy/rules", { method: "POST", json: req }),
    { invalidate: ["policy-rules", "policy"], success: (r) => `Regola salvata: ${r.name}` },
  );
  const toggle = useApiMutation(
    (r: PolicyRule) => api<PolicyRule>(`/api/admin/policy/rules/${r.db_id}`, { method: "PUT", json: withEnabled(r, !r.enabled) }),
    { invalidate: ["policy-rules", "policy"], success: (r) => (r.enabled ? `Regola attivata: ${r.name}` : `Regola disattivata: ${r.name}`) },
  );
  const remove = useApiMutation((id: number) => api<void>(`/api/admin/policy/rules/${id}`, { method: "DELETE" }), {
    invalidate: ["policy-rules", "policy"],
    success: "Regola eliminata",
  });

  // Gli ambiti autorizzati sono regole "consenti": hanno la loro sezione.
  const rules = (q.data ?? []).filter((r) => !isScope(r));
  const current = editing ? rules.find((r) => r.db_id === editing) : undefined;

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h4 className="flex items-center gap-2 text-sm font-medium">
          <ShieldBan className="size-4" /> Regole
        </h4>
        {editing == null && (
          <Button size="sm" variant="outline" onClick={() => setEditing(0)}>
            <Plus /> Nuova regola
          </Button>
        )}
      </div>

      {editing != null && (
        <RuleForm
          key={editing}
          initial={current ? formFromRule(current) : EMPTY_RULE_FORM}
          isNew={!editing}
          pending={save.isPending}
          onCancel={() => setEditing(null)}
          onSubmit={async (f) => {
            const ok = await save.mutateAsync({ id: editing, req: requestFromForm(f) }).catch(() => null);
            if (ok) setEditing(null);
          }}
        />
      )}

      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !q.data ? (
        <div className="text-sm text-muted-foreground">caricamento…</div>
      ) : rules.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nessuna regola: ogni nodo parte, salvo i controlli di accesso e di sandbox.</p>
      ) : (
        <ul className="divide-y rounded-md border text-sm">
          {rules.map((r) => (
            <li key={r.id} className={cn("flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2", !r.enabled && "opacity-60")}>
              <span className="font-medium" title={r.description || undefined}>
                {r.name}
              </span>
              {r.read_only && (
                <span className="rounded border border-sev-medium/40 px-1.5 text-[11px] text-sev-medium" title="Regola delle variabili d'ambiente: si cambia sul server, non dalla console">
                  dall'ambiente
                </span>
              )}
              <PolicyChips chips={ruleChips(r)} />
              {!r.read_only && (
                <span className="ml-auto flex items-center gap-1">
                  {r.updated_at && (
                    <span className="mr-2 text-xs text-muted-foreground" title={r.updated_by ? `da ${r.updated_by}` : undefined}>
                      modificata {timeAgo(r.updated_at)}
                    </span>
                  )}
                  <Switch
                    size="sm"
                    checked={r.enabled}
                    disabled={toggle.isPending}
                    onCheckedChange={() => toggle.mutate(r)}
                    aria-label={r.enabled ? `Disattiva ${r.name}` : `Attiva ${r.name}`}
                    title={r.enabled ? "Attiva: disattivala per sospenderla senza cancellarla" : "Disattivata"}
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
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

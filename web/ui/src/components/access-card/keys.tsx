import { KeyRound } from "lucide-react";
import { ErrorState } from "@/components/states";
import { useApiMutation, useApiQuery } from "@/hooks/api";
import { api } from "@/api/client";
import { listKeys } from "./api";
import { KeyForm } from "./key-form";
import { KeyRow } from "./key-row";
import { tr, useT } from "@/lib/i18n";

/** Sezione "Token API": form di creazione e lista dei token con revoca. */
export function Keys() {
  const t = useT();
  const q = useApiQuery(["api-keys"], listKeys);
  const revoke = useApiMutation((id: number) => api<void>(`/api/admin/api-keys/${id}`, { method: "DELETE" }), { invalidate: ["api-keys"], success: tr("acc.revoked") });

  return (
    <section className="space-y-3">
      <h4 className="flex items-center gap-2 text-sm font-medium">
        <KeyRound className="size-4" /> {t("acc.keysTitle")}
      </h4>
      <KeyForm />

      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !q.data ? (
        <div className="text-sm text-muted-foreground">{t("common.loading")}</div>
      ) : q.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("acc.noKeys")}</p>
      ) : (
        <ul className="divide-y rounded-md border text-sm">
          {q.data.map((k) => (
            <KeyRow key={k.id} k={k} revoking={revoke.isPending} onRevoke={(id) => revoke.mutate(id)} />
          ))}
        </ul>
      )}
    </section>
  );
}

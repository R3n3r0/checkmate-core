// Query TanStack sopra endpoints.ts. La modalità (live/demo) fa parte della
// chiave: passando da una all'altra i dati si ricaricano da soli, e finché la
// sonda iniziale non ha risposto nessuna query parte.

import { useEffect } from "react";
import { useMutation, useQuery, useQueryClient, type QueryKey, type UseQueryOptions } from "@tanstack/react-query";
import { toast } from "sonner";
import * as ep from "@/api/endpoints";
import { onTokenChange } from "@/api/client";
import { useMode } from "@/api/mode";
import { authConfig, loadSession } from "@/api/session";
import { permissionsFor, type Permissions } from "@/lib/permissions";
import type { ApprovalStatus, FindingFilters } from "@/api/types";
import { errorText } from "@/lib/format";

export function useApiQuery<T>(key: QueryKey, fn: () => Promise<T>, opts: Omit<UseQueryOptions<T, Error, T, QueryKey>, "queryKey" | "queryFn"> = {}) {
  const mode = useMode();
  return useQuery<T, Error, T, QueryKey>({
    queryKey: [mode, ...key],
    queryFn: fn,
    ...opts,
    enabled: mode !== "probing" && (opts.enabled ?? true),
  });
}

export const usePlugins = () => useApiQuery(["plugins"], ep.listPlugins, { staleTime: 30_000 });
export const usePluginDocs = (id: string | null) =>
  useApiQuery(["plugin-docs", id], () => ep.getPluginDocs(id!), { enabled: id != null, staleTime: 5 * 60_000 });
export const useWorkflows = () => useApiQuery(["workflows"], ep.listWorkflows);
export const useCatalog = () => useApiQuery(["catalog"], ep.listCatalog, { staleTime: 60_000 });
export const useWorkflow = (id: number | null) => useApiQuery(["workflow", id], () => ep.getWorkflow(id!), { enabled: id != null });
// Lo storico si aggiorna da solo finché c'è un run in corso.
export const useRuns = (wfId: number | null) =>
  useApiQuery(["runs", wfId], () => ep.listRuns(wfId!), {
    enabled: wfId != null,
    refetchInterval: (q) =>
      q.state.data?.some((r) => r.status === "RUNNING" || r.status === "PENDING") ? 3000 : q.state.data?.some((r) => r.status === "WAITING") ? 15_000 : false,
  });
export const useTriggers = (wfId: number | null) => useApiQuery(["triggers", wfId], () => ep.listTriggers(wfId!), { enabled: wfId != null });
export const useHosts = () => useApiQuery(["hosts"], ep.hosts.list);
export const useServices = () => useApiQuery(["services"], ep.services.list);
export const usePortEnables = () => useApiQuery(["ports"], ep.portEnables.list);
export const useFindings = (f: FindingFilters, enabled = true) =>
  useApiQuery(["findings", f], () => ep.listFindings(f), { placeholderData: (prev) => prev, enabled });
export const useFindingHosts = (f: FindingFilters, enabled = true) =>
  useApiQuery(["findings", "hosts", f], () => ep.listFindingHosts(f), { placeholderData: (prev) => prev, enabled });
export const useFinding = (id: number | null) => useApiQuery(["finding", id], () => ep.getFinding(id!), { enabled: id != null });
// La chiave contiene "finding": una modifica del triage la ricarica insieme al dettaglio.
export const useTriageHistory = (id: number | null) => useApiQuery(["finding", "history", id], () => ep.getTriageHistory(id!), { enabled: id != null });
export const useAssets = () => useApiQuery(["assets"], ep.listAssets, { staleTime: 15_000 });
export const useFindingTrend = (days: number) =>
  useApiQuery(["dashboard", "trend", days], () => ep.findingTrend(days), { placeholderData: (prev) => prev, staleTime: 60_000 });
export const useDashboard = () => useApiQuery(["dashboard"], ep.dashboardSummary, { refetchInterval: 60_000 });
export const useLlmSettings = () => useApiQuery(["llm-settings"], ep.getLlmSettings, { staleTime: 30_000 });
export const useSlaSettings = () => useApiQuery(["sla-settings"], ep.getSlaSettings, { staleTime: 30_000 });
export const useApprovalsNotifySettings = () => useApiQuery(["approvals-notify-settings"], ep.getApprovalsNotify, { staleTime: 30_000 });
// Le approvazioni aperte si aggiornano da sole: una decisione può arrivare
// da un'altra persona o da un link firmato.
export const useApprovals = (status: ApprovalStatus | "", runId?: number) =>
  useApiQuery(["approvals", status, runId ?? null], () => ep.listApprovals({ status, run_id: runId }), {
    placeholderData: (prev) => prev,
    refetchInterval: 15_000,
  });
export const useApproval = (id: number | null) => useApiQuery(["approvals", "one", id], () => ep.getApproval(id!), { enabled: id != null });
export const usePluginCapabilities = (id: string | null) =>
  useApiQuery(["plugin-capabilities", id], () => ep.getPluginCapabilities(id!), { enabled: id != null });
export const useAudit =(page: number, size: number) =>
  useApiQuery(["audit", page, size], () => ep.listAudit(page, size), { placeholderData: (prev) => prev });

// Gli ingaggi/perimetro (docs/DESIGN-AUDIT-PRODOTTO.md §6).
export const useEngagements = () => useApiQuery(["engagements"], ep.listEngagements, { staleTime: 15_000 });
// I risultati di un ingaggio si aggiornano da soli finché un run legato è in corso.
export const useEngagementResults = (id: number | null) =>
  useApiQuery(["engagements", "results", id], () => ep.engagementResults(id!), {
    enabled: id != null,
    refetchInterval: (q) =>
      q.state.data?.runs.some((r) => r.status === "RUNNING" || r.status === "PENDING") ? 3000 : q.state.data?.runs.some((r) => r.status === "WAITING") ? 15_000 : false,
  });

/** Utente corrente; si ricarica quando cambia il token salvato. */
export function useSession() {
  const qc = useQueryClient();
  useEffect(() => onTokenChange(() => void qc.invalidateQueries({ predicate: (q) => q.queryKey.includes("me") })), [qc]);
  return useApiQuery(["me"], loadSession, { staleTime: 60_000, retry: false });
}

export const useAuthConfig = () => useApiQuery(["auth-config"], authConfig, { staleTime: Infinity });

/**
 * Permessi del ruolo corrente. Finché la sessione non è nota, o se non
 * risponde, non si permette nulla: il server rifiuterebbe comunque.
 */
export function usePermissions(): Permissions {
  const s = useSession();
  return permissionsFor(s.data?.status === "ok" ? s.data.me.role : null);
}

/** Mutation con toast di errore e invalidazione delle chiavi indicate. */
export function useApiMutation<A, R>(fn: (a: A) => Promise<R>, opts: { invalidate?: string[]; success?: string | ((r: R) => string) } = {}) {
  const qc = useQueryClient();
  return useMutation<R, Error, A>({
    mutationFn: fn,
    onSuccess: (r) => {
      for (const k of opts.invalidate ?? []) void qc.invalidateQueries({ predicate: (q) => q.queryKey.includes(k) });
      if (opts.success) toast.success(typeof opts.success === "function" ? opts.success(r) : opts.success);
    },
    onError: (e) => toast.error(errorText(e)),
  });
}

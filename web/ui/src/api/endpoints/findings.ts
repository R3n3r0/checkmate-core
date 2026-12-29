import { api, ApiError, qs } from "../client";
import { isDemo } from "../mode";
import { arr, normFindingDetail, normPage } from "../normalize";
import * as mock from "../mock";
import { groupByHost } from "@/lib/hosts";
import { applyTriage, triageFormError } from "@/lib/triage";
import { countTriage, demoFilter, demoFindings, findingQuery, withDemoMeta } from "./findings-demo";
import { clone, demo, nextId, nowIso, sleep } from "./state";
import type {
  BulkTriageRequest,
  BulkTriageResult,
  Finding,
  FindingComment,
  FindingDetail,
  FindingEvent,
  FindingFilters,
  HostSummary,
  Page,
  TriageEvent,
  TriageRequest,
} from "../types";

/* ---------------- findings ---------------- */

export async function listFindings(f: FindingFilters): Promise<Page<Finding>> {
  if (isDemo()) {
    await sleep(120);
    const all = demoFilter(f);
    const size = f.size ?? 25;
    const page = f.page ?? 1;
    return { items: all.slice((page - 1) * size, page * size), total: all.length };
  }
  return normPage(await api<Page<Finding>>(`/api/findings${findingQuery(f)}`));
}

/** Finding raggruppati per host (GET /api/findings/hosts), con i filtri della lista; la paginazione è sugli host. */
export async function listFindingHosts(f: FindingFilters): Promise<Page<HostSummary>> {
  if (isDemo()) {
    await sleep(120);
    const rows = demoFilter({ ...f, page: undefined, size: undefined });
    const all = groupByHost(rows).map((h) => ({
      ...withDemoMeta(h),
      asset_id: demo.assets.find((a) => a.host === h.host)?.id ?? 0,
      by_triage: countTriage(rows.filter((x) => x.host === h.host)),
    }));
    const size = f.size ?? 25;
    const page = f.page ?? 1;
    return { items: all.slice((page - 1) * size, page * size), total: all.length };
  }
  const r = normPage(await api<Page<HostSummary>>(`/api/findings/hosts${findingQuery(f)}`));
  return { ...r, items: r.items.map((h) => ({ ...h, endpoints: arr(h.endpoints), tags: arr(h.tags) })) };
}

export async function getFinding(id: number): Promise<FindingDetail> {
  if (isDemo()) {
    const f = demoFindings().find((x) => x.id === id);
    if (!f) throw new ApiError(404, "finding non trovato");
    return { ...withDemoMeta(f), events: mock.MOCK_EVENTS.filter((e) => e.finding_id === id), comments: clone(demo.comments[id] ?? []) };
  }
  return normFindingDetail(await api<FindingDetail>(`/api/findings/${id}`));
}

/* ---------------- triage ---------------- */

/** In demo, come il server: applica la modifica e scrive la voce della storia. */
function demoTriage(id: number, req: TriageRequest): "updated" | "unchanged" {
  const f = demoFindings().find((x) => x.id === id);
  if (!f) throw new ApiError(404, "finding non trovato");
  let next: Finding | null;
  try {
    next = applyTriage(f, req, "demo");
  } catch (e) {
    throw new ApiError(409, errorMessage(e));
  }
  if (!next) return "unchanged";
  demo.triage[id] = {
    triage_state: next.triage_state,
    triage_reason: next.triage_reason,
    triage_expires_at: next.triage_expires_at,
    assignee: next.assignee,
    triage_updated_at: next.triage_updated_at,
    triage_updated_by: next.triage_updated_by,
  };
  (demo.history[id] ??= []).unshift({
    id: nextId(),
    finding_id: id,
    from_state: f.triage_state ?? "none",
    to_state: next.triage_state ?? "none",
    from_assignee: f.assignee ?? "",
    to_assignee: next.assignee ?? "",
    reason: next.triage_reason ?? "",
    expires_at: next.triage_expires_at ?? null,
    actor: "demo",
    cause: "user",
    run_id: 0,
    created_at: nowIso(),
  });
  return "updated";
}

const errorMessage = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Cambia stato di triage e assegnatario di un finding (PATCH /api/findings/{id}/triage). */
export async function triageFinding(id: number, req: TriageRequest): Promise<FindingDetail> {
  if (isDemo()) {
    const err = triageFormError(req);
    if (err) throw new ApiError(400, err);
    demoTriage(id, req);
    return getFinding(id);
  }
  return normFindingDetail(await api<FindingDetail>(`/api/findings/${id}/triage`, { method: "PATCH", json: req }));
}

/** La stessa modifica su più finding (POST /api/findings/triage), al massimo 500. */
export async function bulkTriage(req: BulkTriageRequest): Promise<BulkTriageResult> {
  if (isDemo()) {
    const err = triageFormError(req);
    if (err) throw new ApiError(400, err);
    const out: BulkTriageResult = { updated: 0, unchanged: 0, errors: [] };
    for (const id of [...new Set(req.ids)]) {
      try {
        if (demoTriage(id, req) === "updated") out.updated++;
        else out.unchanged++;
      } catch (e) {
        out.errors.push({ id, error: errorMessage(e) });
      }
    }
    return out;
  }
  const r = await api<BulkTriageResult>("/api/findings/triage", { method: "POST", json: req });
  return { updated: r?.updated ?? 0, unchanged: r?.unchanged ?? 0, errors: arr(r?.errors) };
}

/** Aggiunge un commento (POST /api/findings/{id}/comments). */
export async function addFindingComment(id: number, text: string): Promise<FindingComment> {
  if (isDemo()) {
    const c: FindingComment = { id: nextId(), finding_id: id, author: "demo", text: text.trim(), created_at: nowIso() };
    (demo.comments[id] ??= []).push(c);
    return c;
  }
  return api<FindingComment>(`/api/findings/${id}/comments`, { method: "POST", json: { text } });
}

/** Storia del triage, dalla voce più recente (GET /api/findings/{id}/history). */
export async function getTriageHistory(id: number): Promise<TriageEvent[]> {
  if (isDemo()) return clone(demo.history[id] ?? []);
  return arr(await api<TriageEvent[]>(`/api/findings/${id}/history`));
}

export async function listFindingEvents(p: { workflow_id?: number; since?: string; limit?: number }): Promise<FindingEvent[]> {
  if (isDemo()) {
    return mock.MOCK_EVENTS.filter(
      (e) => (!p.since || e.created_at >= p.since) && (!p.workflow_id || mock.MOCK_FINDINGS.find((f) => f.id === e.finding_id)?.workflow_id === p.workflow_id),
    ).slice(0, p.limit ?? 50);
  }
  return arr(await api<FindingEvent[]>(`/api/findings/events${qs(p)}`));
}

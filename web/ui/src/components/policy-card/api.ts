import { api } from "@/api/client";
import { type PolicyRule, type TargetModesResponse } from "@/lib/policy";

export const listRules = () => api<{ items: PolicyRule[] }>("/api/admin/policy/rules").then((r) => r.items ?? []);
export const listModes = () =>
  api<TargetModesResponse>("/api/admin/policy/modes").then((r) => ({ items: r.items ?? [], applica: r.applica_disponibile === true }));

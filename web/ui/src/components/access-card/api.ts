import { api } from "@/api/client";

export interface ApiKey {
  id: number;
  name: string;
  prefix: string;
  role: string;
  per_team: boolean;
  teams: string[];
  created_by: string;
  created_at: string;
  expires_at?: string;
  last_used?: string;
}

export interface SsoSession {
  id: number;
  subject: string;
  email: string;
  name: string;
  role: string;
  teams: string[];
  created_at: string;
  last_seen: string;
  expires_at: string;
  revalidated_at?: string;
}

export const listKeys = () => api<{ items: ApiKey[] }>("/api/admin/api-keys").then((r) => r.items ?? []);
export const listSessions = () => api<{ items: SsoSession[] }>("/api/admin/sessions").then((r) => r.items ?? []);

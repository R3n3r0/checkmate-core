import { api } from "../client";
import { isDemo } from "../mode";
import { arr } from "../normalize";
import { demo, demoOnly } from "./state";
import type { PluginCapabilities } from "../types";

/* ---------------- capability dei plugin ---------------- */

/** Capability Linux che un plugin installato chiede e quelle concesse. */
export async function getPluginCapabilities(id: string): Promise<PluginCapabilities> {
  if (isDemo()) {
    const p = demo.plugins.find((x) => x.id === id);
    return {
      entry_id: id,
      requested: p?.manifest.capabilities ?? [],
      granted: [],
      grantable: false,
      reason: "Non disponibile in modalità demo",
      allowed: ["CAP_NET_BIND_SERVICE", "CAP_NET_RAW"],
    };
  }
  const r = await api<PluginCapabilities>(`/api/plugins/${encodeURIComponent(id)}/capabilities`);
  return { ...r, requested: arr(r.requested), granted: arr(r.granted), allowed: arr(r.allowed) };
}

/** Concede (o revoca, con un elenco vuoto) le capability a un plugin: solo admin. */
export async function grantPluginCapabilities(id: string, granted: string[]): Promise<PluginCapabilities> {
  if (isDemo()) demoOnly();
  const r = await api<PluginCapabilities>(`/api/plugins/${encodeURIComponent(id)}/capabilities`, { method: "PUT", json: { granted } });
  return { ...r, requested: arr(r.requested), granted: arr(r.granted), allowed: arr(r.allowed) };
}

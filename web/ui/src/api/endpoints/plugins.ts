import { api, request } from "../client";
import { isDemo } from "../mode";
import * as mock from "../mock";
import { normPlugin, normPlugins } from "../normalize";
import { demo, demoOnly, sleep } from "./state";
import type {
  InstalledPlugin,
  Plugin,
  PluginDocs,
  PluginOutput,
  RepoInstallRequest,
  UploadInstallRequest,
} from "../types";

/* ---------------- plugin ---------------- */

export async function listPlugins(): Promise<Plugin[]> {
  if (isDemo()) return demo.plugins.map(normPlugin);
  return normPlugins(await api<Plugin[]>("/api/plugins"));
}

export async function getPluginDocs(id: string): Promise<PluginDocs> {
  if (isDemo()) {
    // In demo non ci sono le schede del server: solo la descrizione estesa.
    const d = demo.plugins.find((p) => p.id === id)?.manifest.details;
    return d ? { markdown: d, source: "manifest" } : { markdown: "", source: "none" };
  }
  return (await api<PluginDocs>(`/api/plugins/${encodeURIComponent(id)}/docs`)) ?? { markdown: "", source: "none" };
}

export async function executePlugin(id: string, config: Record<string, unknown>, timeoutMs?: number): Promise<PluginOutput> {
  if (isDemo()) {
    await sleep(450);
    return mock.MOCK_EXEC[id] ?? { data: {} };
  }
  return api<PluginOutput>("/api/plugins/execute", {
    method: "POST",
    json: { id, config, ...(timeoutMs ? { timeout_ms: timeoutMs } : {}) },
  });
}

export async function installPlugin(req: UploadInstallRequest): Promise<InstalledPlugin> {
  if (isDemo()) demoOnly();
  const fd = new FormData();
  fd.set("file", req.file);
  fd.set("runtime", req.runtime);
  fd.set("trust", req.trust);
  if (req.signature) fd.set("signature", req.signature);
  if (req.rootfs) fd.set("rootfs", req.rootfs);
  // Niente Content-Type esplicito: lo imposta il browser con il boundary.
  const r = await request("/api/plugins/install", { method: "POST", body: fd });
  return (await r.json()) as InstalledPlugin;
}

export async function installPluginFromRepo(req: RepoInstallRequest): Promise<InstalledPlugin> {
  if (isDemo()) demoOnly();
  return api<InstalledPlugin>("/api/plugins/install-repo", { method: "POST", json: req });
}

export async function uninstallPlugin(id: string): Promise<void> {
  if (isDemo()) demoOnly();
  await api<void>(`/api/plugins/${encodeURIComponent(id)}`, { method: "DELETE" });
}

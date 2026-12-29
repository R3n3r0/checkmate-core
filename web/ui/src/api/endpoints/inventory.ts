import { api, ApiError, qs } from "../client";
import { isDemo } from "../mode";
import { arr } from "../normalize";
import { demo, nextId, nowIso } from "./state";
import type { Host, PortEnable, Service } from "../types";

/* ---------------- inventario ---------------- */

type Crud<T, Req> = {
  list: () => Promise<T[]>;
  create: (req: Req) => Promise<T>;
  update: (id: number, req: Req) => Promise<T>;
  remove: (id: number) => Promise<void>;
};

// Le tre risorse dell'inventario hanno la stessa forma REST: la POST vuole la
// barra finale (le route sono registrate come "/api/hosts/").
function crud<T extends { id: number }, Req extends object>(base: string, store: () => T[], set: (v: T[]) => void): Crud<T, Req> {
  return {
    // Le liste sono paginate lato server (size massimo 100, default 10): per
    // l'inventario servono tutte, quindi si leggono le pagine fino all'ultima.
    async list() {
      if (isDemo()) return store();
      const size = 100;
      const all: T[] = [];
      for (let page = 1; page <= 50; page++) {
        const rows = arr(await api<T[]>(`${base}${qs({ page, size })}`));
        all.push(...rows);
        if (rows.length < size) break;
      }
      return all;
    },
    async create(req) {
      if (isDemo()) {
        const row = { ...(req as object), id: nextId(), created_at: nowIso(), updated_at: nowIso() } as unknown as T;
        set([...store(), row]);
        return row;
      }
      return api<T>(`${base}/`, { method: "POST", json: req });
    },
    async update(id, req) {
      if (isDemo()) {
        let out: T | undefined;
        set(store().map((r) => (r.id === id ? (out = { ...r, ...(req as object), updated_at: nowIso() }) : r)));
        if (!out) throw new ApiError(404, "not found");
        return out;
      }
      return api<T>(`${base}/${id}`, { method: "PUT", json: req });
    },
    async remove(id) {
      if (isDemo()) {
        set(store().filter((r) => r.id !== id));
        return;
      }
      await api<void>(`${base}/${id}`, { method: "DELETE" });
    },
  };
}

export const hosts = crud<Host, { ip?: string; alias: string }>("/api/hosts", () => demo.hosts, (v) => (demo.hosts = v));
export const services = crud<Service, { name: string; regex: string }>("/api/services", () => demo.services, (v) => (demo.services = v));
export const portEnables = crud<PortEnable, { port: number; host_id: number; service_id: number | null }>(
  "/api/port-enables",
  () => demo.ports,
  (v) => (demo.ports = v),
);

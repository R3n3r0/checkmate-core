/* ---------- inventario ---------- */

export interface Host {
  id: number;
  ip: string;
  alias: string;
  created_at: string;
  updated_at: string;
}

export interface Service {
  id: number;
  name: string;
  regex: string;
  created_at: string;
  updated_at: string;
}

export interface PortEnable {
  id: number;
  port: number;
  host_id: number;
  service_id: number | null;
  created_at: string;
  updated_at: string;
}

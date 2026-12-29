import type { Host, PortEnable, Service } from "../types";
import { H, ago } from "./common";

export const MOCK_HOSTS: Host[] = [
  { id: 1, ip: "10.0.4.12", alias: "gw-milano-01", created_at: ago(40 * 24 * H), updated_at: ago(3 * 24 * H) },
  { id: 2, ip: "10.0.4.13", alias: "gw-milano-02", created_at: ago(40 * 24 * H), updated_at: ago(40 * 24 * H) },
  { id: 3, ip: "10.0.7.2", alias: "web-prod", created_at: ago(30 * 24 * H), updated_at: ago(2 * 24 * H) },
  { id: 4, ip: "10.0.7.9", alias: "db-replica", created_at: ago(22 * 24 * H), updated_at: ago(22 * 24 * H) },
  { id: 5, ip: "192.168.10.5", alias: "nas-ufficio", created_at: ago(12 * 24 * H), updated_at: ago(12 * 24 * H) },
];

export const MOCK_SERVICES: Service[] = [
  { id: 1, name: "ssh", regex: "^SSH-2\\.0-", created_at: ago(40 * 24 * H), updated_at: ago(40 * 24 * H) },
  { id: 2, name: "https", regex: "HTTP/1\\.[01]", created_at: ago(40 * 24 * H), updated_at: ago(40 * 24 * H) },
  { id: 3, name: "postgres", regex: "^.{0,8}SFATAL", created_at: ago(20 * 24 * H), updated_at: ago(20 * 24 * H) },
];

export const MOCK_PORTS: PortEnable[] = [
  { id: 1, port: 22, host_id: 1, service_id: 1, created_at: ago(40 * 24 * H), updated_at: ago(40 * 24 * H) },
  { id: 2, port: 443, host_id: 1, service_id: 2, created_at: ago(40 * 24 * H), updated_at: ago(40 * 24 * H) },
  { id: 3, port: 22, host_id: 2, service_id: 1, created_at: ago(40 * 24 * H), updated_at: ago(40 * 24 * H) },
  { id: 4, port: 443, host_id: 3, service_id: 2, created_at: ago(30 * 24 * H), updated_at: ago(30 * 24 * H) },
  { id: 5, port: 5432, host_id: 4, service_id: 3, created_at: ago(22 * 24 * H), updated_at: ago(22 * 24 * H) },
  { id: 6, port: 445, host_id: 5, service_id: null, created_at: ago(12 * 24 * H), updated_at: ago(12 * 24 * H) },
];

import type { AuditEntry } from "../types";
import { ago } from "./common";

export const MOCK_AUDIT: AuditEntry[] = (() => {
  const rows: [string, string, number, string][] = [
    ["POST", "/api/workflows/1/run", 200, "operator"],
    ["PUT", "/api/workflows/2", 200, "operator"],
    ["POST", "/api/plugins/install-repo", 401, "operator"],
    ["POST", "/api/plugins/install-repo", 201, "admin"],
    ["DELETE", "/api/plugins/llm-router@so", 204, "admin"],
    ["POST", "/api/workflows/2/triggers", 201, "operator"],
    ["POST", "/api/hosts/", 201, "operator"],
    ["DELETE", "/api/triggers/7", 204, "operator"],
    ["POST", "/api/plugins/execute", 200, "operator"],
    ["POST", "/api/plugins/install", 400, "admin"],
  ];
  return Array.from({ length: 42 }, (_, i) => {
    const [method, path, status, role] = rows[i % rows.length];
    const m = path.match(/\/(\d+|[\w-]+@\w+)(?:\/|$)/);
    return {
      id: 500 - i,
      at: ago(i * 53 * 60_000 + 2 * 60_000),
      method,
      path,
      status,
      role,
      remote_addr: i % 3 === 0 ? "127.0.0.1" : "10.0.1.20",
      target_id: m ? m[1] : "",
    };
  });
})();

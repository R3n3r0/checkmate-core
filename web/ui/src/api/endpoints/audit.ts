import { api, qs } from "../client";
import { isDemo } from "../mode";
import { normPage } from "../normalize";
import * as mock from "../mock";
import type { AuditEntry, Page } from "../types";

/* ---------------- audit ---------------- */

export async function listAudit(page: number, size: number): Promise<Page<AuditEntry>> {
  if (isDemo()) {
    return { items: mock.MOCK_AUDIT.slice((page - 1) * size, page * size), total: mock.MOCK_AUDIT.length };
  }
  return normPage(await api<Page<AuditEntry>>(`/api/audit${qs({ page, size })}`));
}

import type { ApprovalStatus } from "@/api/types";
import { APPROVAL_CLASSES, APPROVAL_STATUS_KEY } from "@/lib/approvals";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export function ApprovalBadge({ status }: { status: ApprovalStatus }) {
  const t = useT();
  return (
    <span className={cn("inline-flex items-center rounded-md border px-1.5 py-0.5 text-xs font-medium whitespace-nowrap", APPROVAL_CLASSES[status])}>
      {APPROVAL_STATUS_KEY[status] ? t(APPROVAL_STATUS_KEY[status]) : status}
    </span>
  );
}

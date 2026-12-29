import type { ApprovalStatus } from "@/api/types";
import { APPROVAL_CLASSES, APPROVAL_LABEL } from "@/lib/approvals";
import { cn } from "@/lib/utils";

export function ApprovalBadge({ status }: { status: ApprovalStatus }) {
  return (
    <span className={cn("inline-flex items-center rounded-md border px-1.5 py-0.5 text-xs font-medium whitespace-nowrap", APPROVAL_CLASSES[status])}>
      {APPROVAL_LABEL[status] ?? status}
    </span>
  );
}

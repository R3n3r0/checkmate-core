import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import type { ApprovalPage } from "@/api/types";
import { VIA_KEY, expiresIn, expiresSoon } from "@/lib/approvals";
import { formatDate } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";
import { ApprovalBadge } from "./approval-badge";

type Props = {
  tab: "pending" | "";
  data: ApprovalPage | undefined;
  error: unknown;
  isPlaceholderData: boolean;
  onRetry: () => void;
  onOpen: (id: number) => void;
};

export function ApprovalsList({ tab, data, error, isPlaceholderData, onRetry, onOpen }: Props) {
  const t = useT();
  if (error) return <ErrorState error={error} onRetry={onRetry} className="m-3" />;
  if (!data)
    return (
      <div className="p-3">
        <RowsSkeleton rows={6} />
      </div>
    );
  if (!data.items.length)
    return (
      <EmptyState title={tab === "pending" ? t("apr.noneOpen") : t("apr.none")} className="m-3">
        {t("apr.fromGate")}
      </EmptyState>
    );
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="pl-4">{t("apr.col.request")}</TableHead>
          <TableHead>{t("apr.col.status")}</TableHead>
          <TableHead className="hidden sm:table-cell">{t("apr.col.workflow")}</TableHead>
          <TableHead className="hidden md:table-cell">{t("apr.col.deadline")}</TableHead>
          <TableHead className="hidden pr-4 lg:table-cell">{t("apr.col.decision")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody className={cn(isPlaceholderData && "opacity-60")}>
        {data.items.map((a) => (
          <TableRow key={a.id} className="cursor-pointer" onClick={() => onOpen(a.id)}>
            <TableCell className="max-w-0 w-full pl-4">
              <div className="truncate font-medium">{a.title}</div>
              <div className="text-xs text-muted-foreground">
                #{a.id} · run #{a.run_id}
                {a.kind === "policy" && <span className="ml-2 text-sev-medium">{t("apr.policyTag")}</span>}
                {a.status === "pending" && a.can_decide && <span className="ml-2 text-primary">{t("apr.youCanDecide")}</span>}
              </div>
            </TableCell>
            <TableCell>
              <ApprovalBadge status={a.status} />
            </TableCell>
            <TableCell className="hidden text-xs sm:table-cell">{a.workflow_name || `#${a.workflow_id}`}</TableCell>
            <TableCell className={cn("hidden text-xs whitespace-nowrap md:table-cell", a.status === "pending" && expiresSoon(a.expires_at) && "text-sev-high")} title={formatDate(a.expires_at)}>
              {a.status === "pending" ? expiresIn(a.expires_at) : formatDate(a.expires_at)}
            </TableCell>
            <TableCell className="hidden pr-4 text-xs lg:table-cell">
              {a.decided_by ? (
                <>
                  <div className="max-w-48 truncate">{a.decided_by}</div>
                  <div className="text-muted-foreground">{VIA_KEY[a.decided_via ?? ""] ? t(VIA_KEY[a.decided_via ?? ""]) : a.decided_via}</div>
                </>
              ) : (
                "—"
              )}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

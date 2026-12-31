import { AlertTriangle, Inbox } from "lucide-react";
import { ApiError } from "@/api/client";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export function ErrorState({ error, onRetry, className }: { error: unknown; onRetry?: () => void; className?: string }) {
  const t = useT();
  const notFound = error instanceof ApiError && error.status === 404;
  return (
    <Alert variant="destructive" className={className}>
      <AlertTriangle />
      <AlertTitle>{notFound ? t("state.notFoundTitle") : t("state.errorTitle")}</AlertTitle>
      <AlertDescription>
        <p>
          {notFound
            ? t("state.notFoundBody")
            : error instanceof Error
              ? error.message
              : String(error)}
        </p>
        {onRetry && (
          <Button size="sm" variant="outline" className="mt-2" onClick={onRetry}>
            {t("common.retry")}
          </Button>
        )}
      </AlertDescription>
    </Alert>
  );
}

export function EmptyState({ title, children, icon: Icon = Inbox, className }: { title: string; children?: React.ReactNode; icon?: typeof Inbox; className?: string }) {
  return (
    <div className={cn("flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed p-10 text-center", className)}>
      <Icon className="size-8 text-muted-foreground/60" />
      <div className="text-sm font-medium">{title}</div>
      {children && <div className="max-w-md text-xs text-muted-foreground">{children}</div>}
    </div>
  );
}

export function RowsSkeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div className="space-y-2">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-9 w-full" />
      ))}
    </div>
  );
}

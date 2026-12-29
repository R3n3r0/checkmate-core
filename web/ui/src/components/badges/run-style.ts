import type { RunStatus } from "@/api/types";
import { CheckCircle2, CircleDashed, CircleSlash, Hourglass, Loader2, XCircle } from "lucide-react";

export const RUN_STYLE: Record<RunStatus, { cls: string; label: string; Icon: typeof CheckCircle2 }> = {
  SUCCESS: { cls: "text-emerald-500 bg-emerald-500/10 border-emerald-500/30", label: "Riuscito", Icon: CheckCircle2 },
  FAILED: { cls: "text-sev-critical bg-sev-critical/10 border-sev-critical/30", label: "Fallito", Icon: XCircle },
  RUNNING: { cls: "text-sev-low bg-sev-low/10 border-sev-low/30", label: "In corso", Icon: Loader2 },
  PENDING: { cls: "text-muted-foreground bg-muted border-border", label: "In attesa", Icon: CircleDashed },
  SKIPPED: { cls: "text-muted-foreground bg-muted border-border", label: "Saltato", Icon: CircleSlash },
  WAITING: { cls: "text-sev-medium bg-sev-medium/10 border-sev-medium/30", label: "In approvazione", Icon: Hourglass },
};

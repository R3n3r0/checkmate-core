// Azioni dell'intestazione: report pianificati via email e export (report
// PDF/HTML e CSV) con i filtri correnti.

import { useState } from "react";
import { ChevronDown, Download, FileCode, FileSpreadsheet, FileText, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { ReportScheduleButton } from "@/components/ReportScheduleDialog";
import { exportFindings, type ExportFormat } from "@/api/endpoints";
import type { FindingFilters } from "@/api/types";
import { errorText } from "@/lib/format";
import { useT } from "@/lib/i18n";

// Formati dell'export: report PDF e HTML (/api/reports) e CSV.
const EXPORTS: { format: ExportFormat; labelKey: string; icon: typeof FileText }[] = [
  { format: "pdf", labelKey: "fnd.reportPdf", icon: FileText },
  { format: "html", labelKey: "fnd.reportHtml", icon: FileCode },
  { format: "csv", labelKey: "", icon: FileSpreadsheet },
];

export function ExportMenu({ filters }: { filters: FindingFilters }) {
  const t = useT();
  const [exporting, setExporting] = useState(false);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <ReportScheduleButton filters={filters} />
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" size="sm" disabled={exporting}>
            {exporting ? <Loader2 className="animate-spin" /> : <Download />} {t("fnd.exportReport")} <ChevronDown />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">{t("fnd.withCurrentFilters")}</DropdownMenuLabel>
          {EXPORTS.map(({ format, labelKey, icon: Icon }) => (
            <DropdownMenuItem
              key={format}
              onSelect={async () => {
                setExporting(true);
                try {
                  await exportFindings(filters, format);
                } catch (e) {
                  toast.error(t("fnd.exportFailed", { err: errorText(e) }));
                }
                setExporting(false);
              }}
            >
              <Icon /> {labelKey ? t(labelKey) : "CSV"}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  );
}

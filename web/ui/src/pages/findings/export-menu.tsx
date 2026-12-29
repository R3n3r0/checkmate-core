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

// Formati dell'export: report PDF e HTML (/api/reports) e CSV.
const EXPORTS: { format: ExportFormat; label: string; icon: typeof FileText }[] = [
  { format: "pdf", label: "Report PDF", icon: FileText },
  { format: "html", label: "Report HTML", icon: FileCode },
  { format: "csv", label: "CSV", icon: FileSpreadsheet },
];

export function ExportMenu({ filters }: { filters: FindingFilters }) {
  const [exporting, setExporting] = useState(false);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <ReportScheduleButton filters={filters} />
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" size="sm" disabled={exporting}>
            {exporting ? <Loader2 className="animate-spin" /> : <Download />} Esporta report <ChevronDown />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">Con i filtri correnti</DropdownMenuLabel>
          {EXPORTS.map(({ format, label, icon: Icon }) => (
            <DropdownMenuItem
              key={format}
              onSelect={async () => {
                setExporting(true);
                try {
                  await exportFindings(filters, format);
                } catch (e) {
                  toast.error(`Export fallito: ${errorText(e)}`);
                }
                setExporting(false);
              }}
            >
              <Icon /> {label}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  );
}

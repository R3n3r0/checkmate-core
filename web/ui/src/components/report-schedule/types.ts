import type { ReportScheduleForm } from "@/lib/reportSchedule";

/** Setter tipizzato per un singolo campo del form. */
export type SetField = <K extends keyof ReportScheduleForm>(k: K, v: ReportScheduleForm[K]) => void;

/** Restituisce l'errore da mostrare per un campo, se il form è stato toccato. */
export type ShowError = (k: keyof ReportScheduleForm) => string | undefined;

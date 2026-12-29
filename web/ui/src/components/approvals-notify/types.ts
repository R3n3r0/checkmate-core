// Tipi condivisi tra i sottocomponenti della card "Notifica approvazioni":
// la firma del setter tipizzato, la mappa degli errori di validazione e le
// props comuni ai pannelli dei campi per canale.

import type { ApprovalsNotifyConfig } from "@/api/types";

export type SetField = <K extends keyof ApprovalsNotifyConfig>(k: K, v: ApprovalsNotifyConfig[K]) => void;

export type NotifyErrors = Partial<Record<string, string>>;

export interface FieldProps {
  cfg: ApprovalsNotifyConfig;
  set: SetField;
  errors: NotifyErrors;
  canEdit: boolean;
}

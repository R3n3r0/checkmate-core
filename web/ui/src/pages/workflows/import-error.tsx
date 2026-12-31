// Banner dell'errore dell'ultimo import, con chiusura manuale.

import { useT } from "@/lib/i18n";

export function ImportError({ message, onDismiss }: { message: string; onDismiss: () => void }) {
  const t = useT();
  return (
    <div role="alert" className="mb-3 flex items-start gap-2 rounded-md border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
      <span className="min-w-0 flex-1 break-words">{message}</span>
      <button type="button" className="shrink-0 underline" onClick={onDismiss}>
        {t("wf.close")}
      </button>
    </div>
  );
}

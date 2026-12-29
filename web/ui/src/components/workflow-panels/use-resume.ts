// Ripresa di un run fallito: il server crea un run nuovo che riusa gli esiti
// riusciti. Ritorna il run nuovo, o null se la ripresa è stata rifiutata
// (il messaggio, per esempio «il workflow è cambiato», finisce in un toast).

import { useState } from "react";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import * as ep from "@/api/endpoints";
import type { RunResponse } from "@/api/types";
import { errorText } from "@/lib/format";

export function useResume() {
  const qc = useQueryClient();
  const [resuming, setResuming] = useState<number | null>(null);
  const resume = async (runId: number): Promise<RunResponse | null> => {
    setResuming(runId);
    try {
      const run = await ep.resumeRun(runId);
      void qc.invalidateQueries({ predicate: (x) => ["runs", "dashboard", "findings"].some((k) => x.queryKey.includes(k)) });
      (run.status === "SUCCESS" ? toast.success : toast.error)(
        run.status === "SUCCESS" ? `Ripresa riuscita: esecuzione #${run.id}` : `Ripresa fallita: esecuzione #${run.id}`,
      );
      return run;
    } catch (e) {
      toast.error(errorText(e));
      return null;
    } finally {
      setResuming(null);
    }
  };
  return { resume, resuming };
}

// Finding aperti del workflow per gravità: solo i conteggi, una richiesta per soglia.

import { useApiQuery } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import { SEVERITIES } from "@/lib/severity";
import { countsFromCumulative, emptyCounts } from "../nodeview";

/** Finding aperti del workflow per gravità: solo i conteggi, una richiesta per soglia. */
export function useOpenFindings(wfId: number | null) {
  return useApiQuery(
    ["findings", "workflow-summary", wfId],
    async () => {
      const atLeast = emptyCounts();
      const pages = await Promise.all(SEVERITIES.map((s) => ep.listFindings({ workflow_id: wfId!, status: "open", severity: s, size: 1 })));
      SEVERITIES.forEach((s, i) => (atLeast[s] = pages[i].total));
      return countsFromCumulative(atLeast);
    },
    { enabled: wfId != null, staleTime: 15_000 },
  );
}

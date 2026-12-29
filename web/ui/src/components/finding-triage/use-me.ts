import { useSession } from "@/hooks/api";

/** L'identità dell'utente corrente, per «Assegna a me»: l'email SSO o il nome. */
export function useMe(): string {
  const s = useSession();
  if (s.data?.status !== "ok") return "";
  return s.data.me.email || s.data.me.user || "";
}

// Le query da ricaricare dopo una modifica: lista, gruppi per host,
// dettaglio e storia (chiavi con "finding"/"findings") e la dashboard.
export const INVALIDATE = ["findings", "finding", "dashboard"];

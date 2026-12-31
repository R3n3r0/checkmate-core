// Regole dei metadati degli host (proprietario, tag, note): le stesse del
// server, applicate dalla console prima di mandare il form così l'errore si
// vede subito.

import { tr } from "@/lib/i18n";

/** Valore dei filtri owner e criticality che seleziona gli host che non li hanno. */
export const NO_VALUE = "-";

// Limiti di services/assets e services/findings.
export const MAX_TAGS = 20;
export const MAX_TAG_LENGTH = 50;
export const MAX_OWNER = 200;
export const MAX_NOTES = 4000;

const TAG = /^[a-z0-9][a-z0-9._:/-]*$/;

/**
 * Legge i tag scritti in un campo di testo, separati da virgole o spazi:
 * minuscoli, senza doppioni, nell'ordine dato. invalid sono quelli che il
 * server rifiuterebbe.
 */
export function parseTags(input: string): { tags: string[]; invalid: string[] } {
  const tags: string[] = [];
  const invalid: string[] = [];
  for (const raw of input.split(/[\s,]+/)) {
    const t = raw.trim().toLowerCase();
    if (!t) continue;
    if (t.length > MAX_TAG_LENGTH || !TAG.test(t)) invalid.push(raw);
    else if (!tags.includes(t)) tags.push(t);
  }
  return { tags, invalid };
}

/** Il proprietario come lo salva il server: spazi ridotti a uno, su una riga. */
export const normalizeOwner = (s: string): string => s.trim().split(/\s+/).filter(Boolean).join(" ");

/** Perché un form di metadati non va mandato; undefined se va bene. */
export function assetFormError(f: { host: string; owner: string; tags: string; notes: string }): string | undefined {
  if (!f.host.trim()) return tr("asset.err.host");
  const owner = normalizeOwner(f.owner);
  if (owner === NO_VALUE) return tr("asset.err.ownerInvalid", { v: NO_VALUE });
  if ([...owner].length > MAX_OWNER) return tr("asset.err.ownerLong", { max: MAX_OWNER });
  const { tags, invalid } = parseTags(f.tags);
  if (invalid.length) return tr("asset.err.tagInvalid", { tag: invalid[0] });
  if (tags.length > MAX_TAGS) return tr("asset.err.maxTags", { max: MAX_TAGS });
  if ([...f.notes.trim()].length > MAX_NOTES) return tr("asset.err.notesLong", { max: MAX_NOTES });
  return undefined;
}

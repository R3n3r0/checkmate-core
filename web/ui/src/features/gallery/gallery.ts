// Il render "gallery" di un plugin (web-screenshot): immagini con titolo,
// stato e URL. Il render arriva da un plugin che può non essere fidato: qui
// si tengono solo PNG e JPEG veri (firma dei primi byte), in base64 pulito e
// entro un tetto, da mostrare come data: URI dentro un <img>. Niente link
// verso i siti, niente SVG (che può contenere script).

/** Tetti della galleria: le stesse grandezze di web-screenshot (≤ 50 URL, ≤ 3 MiB per immagine). */
export const MAX_IMAGES = 50;
export const MAX_IMAGE_BYTES = 3 << 20;
const MAX_TEXT = 200;

export interface GalleryImage {
  url: string;
  finalUrl?: string;
  title?: string;
  status?: number;
  src: string;
}

export interface GalleryRow {
  url: string;
  error: string;
}

export interface GalleryData {
  images: GalleryImage[];
  /** Le URL che non hanno un'immagine, con il motivo. */
  failures: GalleryRow[];
  /** Vero se la console ha scartato immagini oltre il tetto o non valide. */
  dropped: number;
}

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

function text(v: unknown): string | undefined {
  if (typeof v !== "string" || v.trim() === "") return undefined;
  const clean = Array.from(v.trim(), (c) => (c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127 ? " " : c)).join("");
  return clean.length > MAX_TEXT ? clean.slice(0, MAX_TEXT - 1) + "…" : clean;
}

/** I primi byte del base64 bastano per la firma: PNG "iVBORw0KGgo", JPEG "/9j/". */
function signatureOk(b64: string, type: string): boolean {
  if (type === "image/png") return b64.startsWith("iVBORw0KGgo");
  if (type === "image/jpeg") return b64.startsWith("/9j/");
  return false;
}

/** Legge il render di una galleria; null se non c'è nulla da mostrare. */
export function galleryFromRender(render: unknown): GalleryData | null {
  if (render == null || typeof render !== "object") return null;
  const r = render as Record<string, unknown>;
  const out: GalleryData = { images: [], failures: [], dropped: 0 };
  if (Array.isArray(r.images)) {
    for (const x of r.images) {
      if (x == null || typeof x !== "object") continue;
      const im = x as Record<string, unknown>;
      const url = text(im.url);
      const type = typeof im.content_type === "string" ? im.content_type : "";
      const b64 = typeof im.base64 === "string" ? im.base64 : "";
      if (
        !url ||
        out.images.length >= MAX_IMAGES ||
        b64.length === 0 ||
        (b64.length * 3) / 4 > MAX_IMAGE_BYTES ||
        !BASE64.test(b64) ||
        !signatureOk(b64, type)
      ) {
        out.dropped++;
        continue;
      }
      const status = typeof im.status === "number" && im.status > 0 && im.status < 1000 ? im.status : undefined;
      out.images.push({ url, finalUrl: text(im.final_url), title: text(im.title), status, src: `data:${type};base64,${b64}` });
    }
  }
  if (Array.isArray(r.rows)) {
    for (const x of r.rows) {
      if (x == null || typeof x !== "object") continue;
      const row = x as Record<string, unknown>;
      const url = text(row.url);
      const error = text(row.error);
      if (url && error && out.failures.length < MAX_IMAGES) out.failures.push({ url, error });
    }
  }
  if (out.images.length === 0 && out.failures.length === 0) return null;
  return out;
}

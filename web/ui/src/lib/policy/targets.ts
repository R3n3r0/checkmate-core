// Lettura di un singolo bersaglio di un ambito come policy.ParseModello con
// OpzioniPerimetro: un nome, un *.dominio, un IP o una rete, nella forma
// normalizzata del server, con lo stesso parsing di netip.

/**
 * Un bersaglio come policy.ParseModello con OpzioniPerimetro: un nome, un
 * *.dominio (i sottodomini), un IP o una rete al massimo /16 (/112 in IPv6),
 * senza "*" e senza indirizzi link-local, multicast o non specificati. Il
 * valore è nella forma normalizzata del server (Modello.String).
 */
export function parseTarget(s: string): { value: string } | { error: string } {
  const v = s.trim();
  if (!v) return { error: "voce vuota" };
  if (v === "*") return { error: "«*» non è ammesso: elenca gli host, i domini (*.esempio.it) o le reti del team" };
  if (v.includes("/")) {
    const pref = parsePrefix(v);
    if (!pref) return { error: `«${v}» non è una rete valida (es. 203.0.113.0/24)` };
    const s4 = pref.ip.v4;
    if (pref.bits < (s4 ? 16 : 112)) return { error: `la rete ${formatPrefix(pref)} è troppo ampia (al massimo /16 in IPv4, /112 in IPv6)` };
    if (VIETATE.some((n) => overlaps(n, pref))) return { error: `la rete ${formatPrefix(pref)} contiene indirizzi link-local, multicast o non specificati` };
    return { value: formatPrefix(pref) };
  }
  const ip = parseAddr(v.replace(/^\[/, "").replace(/\]$/, ""));
  if (ip) {
    const a = unmap(ip);
    if (VIETATI.some((n) => contains(n, a))) return { error: `l'indirizzo ${formatAddr(a)} è link-local, multicast o non specificato` };
    return { value: formatAddr(a) };
  }
  const nome = v.toLowerCase().replace(/\.$/, "");
  if (nome.startsWith("*.")) {
    const dominio = nome.slice(2);
    if (!NOME_DNS.test(dominio) || (!dominio.includes(".") && dominio !== "localhost")) return { error: `«${v}» non è un dominio valido` };
    return { value: nome };
  }
  if (nome.length > 253 || !NOME_DNS.test(nome)) return { error: `«${v}» non è un host, un dominio, un IP o una rete validi` };
  return { value: nome };
}

/** policy.nomeDNS: un hostname, anche con underscore. */
const NOME_DNS = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/;

/** Un indirizzo come byte: 4 per IPv4, 16 per IPv6 (anche IPv4-mapped). */
interface Addr {
  v4: boolean;
  b: number[];
}
interface Prefix {
  ip: Addr;
  bits: number;
}

/** IPv4 come netip: quattro decimali senza zeri iniziali. */
function parseV4(s: string): number[] | null {
  const p = s.split(".");
  if (p.length !== 4 || p.some((x) => !/^(0|[1-9]\d{0,2})$/.test(x) || +x > 255)) return null;
  return p.map(Number);
}

/** IPv6 come netip, senza zona: al più un "::", che vale almeno un gruppo, e un IPv4 in coda. */
function parseV6(s: string): number[] | null {
  if (!s.includes(":")) return null;
  let head = s;
  let tail: number[] = [];
  const last = s.lastIndexOf(":");
  if (s.slice(last + 1).includes(".")) {
    const v4 = parseV4(s.slice(last + 1));
    if (!v4) return null;
    tail = v4;
    head = s.slice(0, last + 1).endsWith("::") ? s.slice(0, last + 1) : s.slice(0, last);
  }
  const parts = head.split("::");
  if (parts.length > 2) return null;
  const gruppi = (x: string) => (x === "" ? [] : x.split(":"));
  const a = gruppi(parts[0]);
  const b = parts.length === 2 ? gruppi(parts[1]) : [];
  const want = 8 - tail.length / 2;
  if ([...a, ...b].some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  if (parts.length === 1 ? a.length !== want : a.length + b.length >= want) return null;
  const g = [...a, ...Array<string>(want - a.length - b.length).fill("0"), ...b].map((x) => parseInt(x, 16));
  return [...g.flatMap((x) => [x >> 8, x & 0xff]), ...tail];
}

function parseAddr(s: string): Addr | null {
  const v4 = parseV4(s);
  if (v4) return { v4: true, b: v4 };
  const v6 = parseV6(s);
  return v6 ? { v4: false, b: v6 } : null;
}

function parsePrefix(s: string): Prefix | null {
  const i = s.indexOf("/");
  const ip = parseAddr(s.slice(0, i));
  const bitsStr = s.slice(i + 1);
  if (!ip || !/^(0|[1-9]\d{0,2})$/.test(bitsStr)) return null;
  const bits = +bitsStr;
  if (bits > ip.b.length * 8) return null;
  return { ip: mask(ip, bits), bits };
}

const isMapped = (a: Addr) => !a.v4 && a.b.slice(0, 10).every((x) => x === 0) && a.b[10] === 0xff && a.b[11] === 0xff;
const unmap = (a: Addr): Addr => (isMapped(a) ? { v4: true, b: a.b.slice(12) } : a);

function mask(a: Addr, bits: number): Addr {
  return { v4: a.v4, b: a.b.map((x, i) => (i * 8 >= bits ? 0 : i * 8 + 8 <= bits ? x : x & (0xff << (8 - (bits - i * 8))) & 0xff)) };
}

/** Come netip.Addr.String: IPv6 con la sequenza di zeri più lunga (almeno due gruppi) compressa. */
function formatAddr(a: Addr): string {
  if (a.v4) return a.b.join(".");
  if (isMapped(a)) return `::ffff:${a.b.slice(12).join(".")}`;
  const g = Array.from({ length: 8 }, (_, i) => (a.b[2 * i] << 8) | a.b[2 * i + 1]);
  let [zs, ze] = [-1, -1];
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i >= 2 && j - i > ze - zs) [zs, ze] = [i, j];
    i = j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(":");
  return zs < 0 ? hex(g) : `${hex(g.slice(0, zs))}::${hex(g.slice(ze))}`;
}

const formatPrefix = (p: Prefix) => `${formatAddr(p.ip)}/${p.bits}`;

const net = (s: string): Prefix => parsePrefix(s)!;
/** policy.retiVietate. */
const VIETATE = ["169.254.0.0/16", "fe80::/10", "0.0.0.0/32", "224.0.0.0/4", "ff00::/8"].map(net);
/** policy.IndirizzoVietato: link-local, non specificato, multicast. */
const VIETATI = ["169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/32", "fe80::/10", "ff00::/8", "::/128"].map(net);

/** La rete contiene l'indirizzo (della stessa famiglia, come netip). */
function contains(p: Prefix, a: Addr): boolean {
  if (p.ip.v4 !== a.v4) return false;
  const m = mask(a, p.bits);
  return m.b.every((x, i) => x === p.ip.b[i]);
}

/** Le due reti si sovrappongono (della stessa famiglia, come netip.Prefix.Overlaps). */
function overlaps(p: Prefix, q: Prefix): boolean {
  if (p.ip.v4 !== q.ip.v4) return false;
  const bits = Math.min(p.bits, q.bits);
  return mask(p.ip, bits).b.every((x, i) => x === mask(q.ip, bits).b[i]);
}

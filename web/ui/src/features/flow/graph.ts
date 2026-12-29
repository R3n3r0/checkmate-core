// Algoritmi sul grafo del flow, indipendenti da React Flow: ordinamento
// topologico, profondità dei cicli e layout automatico a livelli.

export type Id = string | number;

/** Ordine topologico (Kahn). I nodi in un ciclo restano in fondo, nell'ordine dato. */
export function topoOrder<T extends Id>(ids: T[], edges: [T, T][]): T[] {
  const indeg = new Map<T, number>(ids.map((id) => [id, 0]));
  const next = new Map<T, T[]>();
  for (const [a, b] of edges) {
    if (!indeg.has(a) || !indeg.has(b)) continue;
    indeg.set(b, (indeg.get(b) ?? 0) + 1);
    next.set(a, [...(next.get(a) ?? []), b]);
  }
  const queue = ids.filter((id) => indeg.get(id) === 0);
  const out: T[] = [];
  while (queue.length) {
    const n = queue.shift()!;
    out.push(n);
    for (const m of next.get(n) ?? []) {
      indeg.set(m, (indeg.get(m) ?? 0) - 1);
      if (indeg.get(m) === 0) queue.push(m);
    }
  }
  for (const id of ids) if (!out.includes(id)) out.push(id);
  return out;
}

/**
 * Per ogni nodo, quanti cicli lo racchiudono: un nodo a valle di un nodo che
 * itera gira una volta per elemento, finché un nodo che aggrega (Collects)
 * non chiude il ciclo. Rispecchia la semantica dell'engine.
 */
export function iterationPlan<T extends Id>(
  ids: T[],
  edges: [T, T][],
  iterating: Set<T>,
  collects: (id: T) => boolean,
): { id: T; loops: number }[] {
  const parents = new Map<T, T[]>();
  for (const [a, b] of edges) parents.set(b, [...(parents.get(b) ?? []), a]);
  const loops = new Map<T, number>();
  const order = topoOrder(ids, edges);
  for (const id of order) {
    let l = 0;
    for (const p of parents.get(id) ?? []) {
      l = Math.max(l, (loops.get(p) ?? 0) + (iterating.has(p) ? 1 : 0));
    }
    if (collects(id)) l = Math.max(0, l - 1);
    loops.set(id, l);
  }
  return order.map((id) => ({ id, loops: loops.get(id) ?? 0 }));
}

/**
 * Incroci fra gli archi che collegano le stesse due colonne: due archi
 * a→b e c→d si incrociano se a sta sopra c ma b sotto d. Gli archi fra
 * coppie di colonne diverse non si confrontano: basta come misura per
 * scegliere fra due ordini.
 */
export function crossings<T extends Id>(layers: T[][], edges: [T, T][]): number {
  const where = new Map<T, { l: number; i: number }>();
  layers.forEach((ls, l) => ls.forEach((id, i) => where.set(id, { l, i })));
  type At = { l: number; i: number };
  const segs: { a: At; b: At }[] = [];
  for (const [x, y] of edges) {
    const a = where.get(x);
    const b = where.get(y);
    if (a && b && a.l !== b.l) segs.push({ a, b });
  }
  let n = 0;
  for (let x = 0; x < segs.length; x++) {
    for (let y = x + 1; y < segs.length; y++) {
      const p = segs[x];
      const q = segs[y];
      if (p.a.l !== q.a.l || p.b.l !== q.b.l) continue;
      if ((p.a.i - q.a.i) * (p.b.i - q.b.i) < 0) n++;
    }
  }
  return n;
}

/**
 * Ordina i nodi dentro ogni colonna col metodo del baricentro: a ogni
 * passata un nodo va alla posizione media (relativa) dei suoi vicini nelle
 * colonne già sistemate, prima da sinistra a destra poi al contrario. Si
 * tiene l'ordine con meno incroci; a parità resta quello di partenza.
 */
export function orderLayers<T extends Id>(layers: T[][], edges: [T, T][], sweeps = 4): T[][] {
  const parents = new Map<T, T[]>();
  const children = new Map<T, T[]>();
  for (const [a, b] of edges) {
    parents.set(b, [...(parents.get(b) ?? []), a]);
    children.set(a, [...(children.get(a) ?? []), b]);
  }
  const rel = (i: number, n: number) => (n > 1 ? i / (n - 1) : 0.5);
  const relPos = (ls: T[][]) => {
    const m = new Map<T, number>();
    for (const l of ls) l.forEach((id, i) => m.set(id, rel(i, l.length)));
    return m;
  };
  const reorder = (l: T[], pos: Map<T, number>, nb: Map<T, T[]>) => {
    const score = new Map<T, number>();
    l.forEach((id, i) => {
      const ps = (nb.get(id) ?? []).map((x) => pos.get(x)).filter((v): v is number => v !== undefined);
      // Senza vicini il nodo resta dov'era, in termini relativi.
      score.set(id, ps.length ? ps.reduce((a, b) => a + b, 0) / ps.length : rel(i, l.length));
    });
    const idx = new Map(l.map((id, i) => [id, i]));
    return [...l].sort((a, b) => score.get(a)! - score.get(b)! || idx.get(a)! - idx.get(b)!);
  };
  const cur = layers.map((l) => [...l]);
  let best = layers.map((l) => [...l]);
  let bestN = crossings(best, edges);
  for (let s = 0; s < sweeps && bestN > 0; s++) {
    for (let i = 1; i < cur.length; i++) cur[i] = reorder(cur[i], relPos(cur.slice(0, i)), parents);
    for (let i = cur.length - 2; i >= 0; i--) cur[i] = reorder(cur[i], relPos(cur.slice(i + 1)), children);
    const n = crossings(cur, edges);
    if (n < bestN) {
      best = cur.map((l) => [...l]);
      bestN = n;
    }
  }
  return best;
}

/**
 * Layout a livelli da sinistra a destra: la colonna di un nodo è la lunghezza
 * del cammino più lungo che lo raggiunge, e una sorgente si avvicina ai suoi
 * figli. Dentro le colonne l'ordine viene da orderLayers, partendo
 * dall'ordine di `ids` (di solito per posizione verticale), e le colonne si
 * centrano fra loro. Basta per i flow di questa console senza dagre.
 */
export function layeredLayout<T extends Id>(
  ids: T[],
  edges: [T, T][],
  opts: { colWidth?: number; rowHeight?: number; heights?: Map<T, number>; gap?: number } = {},
): Map<T, { x: number; y: number }> {
  const colW = opts.colWidth ?? 300;
  const gap = opts.gap ?? 40;
  const known = new Set(ids);
  const es = edges.filter(([a, b]) => known.has(a) && known.has(b) && a !== b);
  const parents = new Map<T, T[]>();
  const children = new Map<T, T[]>();
  for (const [a, b] of es) {
    parents.set(b, [...(parents.get(b) ?? []), a]);
    children.set(a, [...(children.get(a) ?? []), b]);
  }
  const col = new Map<T, number>();
  for (const id of topoOrder(ids, es)) {
    let c = 0;
    for (const p of parents.get(id) ?? []) c = Math.max(c, (col.get(p) ?? 0) + 1);
    col.set(id, c);
  }
  // Una sorgente che alimenta solo nodi lontani si sposta accanto a loro:
  // archi più corti, meno fili che attraversano le colonne.
  for (const id of ids) {
    const ch = children.get(id) ?? [];
    if ((parents.get(id) ?? []).length || !ch.length) continue;
    col.set(id, Math.max(col.get(id) ?? 0, Math.min(...ch.map((c) => col.get(c) ?? 0)) - 1));
  }
  const nCols = Math.max(0, ...[...col.values()].map((c) => c + 1));
  const layers: T[][] = Array.from({ length: nCols }, () => []);
  for (const id of ids) layers[col.get(id) ?? 0].push(id);
  const ordered = orderLayers(layers, es);

  const h = (id: T) => opts.heights?.get(id) ?? opts.rowHeight ?? 140;
  const colH = ordered.map((l) => l.reduce((s, id) => s + h(id), 0) + Math.max(0, l.length - 1) * gap);
  const maxH = Math.max(0, ...colH);
  const pos = new Map<T, { x: number; y: number }>();
  ordered.forEach((l, c) => {
    let y = 40 + Math.round((maxH - colH[c]) / 2);
    for (const id of l) {
      pos.set(id, { x: 40 + c * colW, y });
      y += h(id) + gap;
    }
  });
  return pos;
}

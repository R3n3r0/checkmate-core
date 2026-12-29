// Helper temporali condivisi dai dati di esempio: un unico "adesso" per tutti
// i moduli, così i timestamp relativi restano coerenti fra loro.
export const H = 3600_000;
export const now = Date.now();
export const ago = (ms: number) => new Date(now - ms).toISOString();

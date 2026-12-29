// Marchio della console nella sidebar: sigla circolare e, se non compatta,
// nome prodotto con sottotitolo.

export function Logo({ compact }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5 px-1">
      <svg viewBox="0 0 32 32" fill="none" className="size-7 shrink-0 text-primary" aria-hidden="true">
        <circle cx="16" cy="16" r="14" stroke="currentColor" strokeWidth="1.4" opacity=".35" />
        <circle cx="16" cy="16" r="8.5" stroke="currentColor" strokeWidth="1.4" opacity=".6" />
        <circle cx="16" cy="16" r="2.6" fill="currentColor" />
        <path d="M16 16 L27 9" stroke="currentColor" strokeWidth="1.6" />
      </svg>
      {!compact && (
        <div className="leading-tight">
          <div className="text-sm font-semibold tracking-tight">checkmate</div>
          <div className="text-[11px] text-muted-foreground">continuous scanner</div>
        </div>
      )}
    </div>
  );
}

// Intestazione di sezione del riepilogo workflow: titolo in maiuscoletto e un'azione opzionale.

export function Section({ title, children, action }: { title: string; children: React.ReactNode; action?: React.ReactNode }) {
  return (
    <section className="space-y-1.5">
      <div className="flex items-center justify-between">
        <h4 className="text-[11px] font-semibold tracking-wider text-muted-foreground uppercase">{title}</h4>
        {action}
      </div>
      {children}
    </section>
  );
}

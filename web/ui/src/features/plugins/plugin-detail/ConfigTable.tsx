// Tabella dei parametri di configurazione dichiarati dal manifest del plugin.

import type { SchemaRow } from "../docs";

export function ConfigTable({ rows }: { rows: SchemaRow[] }) {
  if (!rows.length) return <p className="text-xs text-muted-foreground">Nessun parametro di configurazione.</p>;
  return (
    <div className="overflow-x-auto rounded-md border">
      <table className="w-full text-xs">
        <thead className="bg-muted/60 text-left">
          <tr>
            <th className="px-2 py-1.5 font-medium">Campo</th>
            <th className="px-2 py-1.5 font-medium">Tipo</th>
            <th className="px-2 py-1.5 font-medium">Default</th>
            <th className="px-2 py-1.5 font-medium">Descrizione</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.name} className="border-t align-top">
              <td className="px-2 py-1.5 font-mono">
                {r.name}
                {r.required && <span className="text-sev-critical" title="obbligatorio">*</span>}
              </td>
              <td className="px-2 py-1.5 font-mono text-muted-foreground">{r.type}</td>
              <td className="px-2 py-1.5 font-mono break-all">{r.def || "—"}</td>
              <td className="px-2 py-1.5">
                {r.title && <div className="font-medium">{r.title}</div>}
                {r.description && <div className="text-muted-foreground">{r.description}</div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

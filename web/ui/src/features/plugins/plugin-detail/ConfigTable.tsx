// Tabella dei parametri di configurazione dichiarati dal manifest del plugin.

import type { SchemaRow } from "../docs";
import { useT } from "@/lib/i18n";

export function ConfigTable({ rows }: { rows: SchemaRow[] }) {
  const t = useT();
  if (!rows.length) return <p className="text-xs text-muted-foreground">{t("pld.noConfigParams")}</p>;
  return (
    <div className="overflow-x-auto rounded-md border">
      <table className="w-full text-xs">
        <thead className="bg-muted/60 text-left">
          <tr>
            <th className="px-2 py-1.5 font-medium">{t("pld.colField")}</th>
            <th className="px-2 py-1.5 font-medium">{t("pld.colType")}</th>
            <th className="px-2 py-1.5 font-medium">{t("pld.colDefault")}</th>
            <th className="px-2 py-1.5 font-medium">{t("pld.colDesc")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.name} className="border-t align-top">
              <td className="px-2 py-1.5 font-mono">
                {r.name}
                {r.required && <span className="text-sev-critical" title={t("pld.requiredTip")}>*</span>}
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

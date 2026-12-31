// Azioni dell'intestazione: input di file nascosto per l'import e il pulsante
// «Nuovo workflow». Visibili solo con permesso di scrittura.

import type { RefObject } from "react";
import { Link } from "react-router";
import { Loader2, Plus, Upload } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n";

export function HeaderActions({
  fileRef,
  importing,
  onImport,
}: {
  fileRef: RefObject<HTMLInputElement | null>;
  importing: boolean;
  onImport: (f: File) => void;
}) {
  const t = useT();
  return (
    <div className="flex items-center gap-2">
      <input
        ref={fileRef}
        type="file"
        accept="application/json,.json"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = "";
          if (f) onImport(f);
        }}
      />
      <Button size="sm" variant="outline" disabled={importing} onClick={() => fileRef.current?.click()} title={t("wf.importTip")}>
        {importing ? <Loader2 className="animate-spin" /> : <Upload />} {t("wf.import")}
      </Button>
      <Button size="sm" asChild>
        <Link to="/workflows/new">
          <Plus /> {t("wf.newWorkflow")}
        </Link>
      </Button>
    </div>
  );
}

// Interruttore lingua: un clic alterna inglese e italiano. Mostra la sigla
// della lingua attiva sull'icona, come il bottone del tema.

import { Languages } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";

export function LocaleToggle() {
  const { locale, toggle, t } = useI18n();
  return (
    <Button variant="ghost" size="icon" className="relative" onClick={toggle} aria-label={t("shell.language")} title={t("shell.language")}>
      <Languages />
      <span className="absolute bottom-0.5 right-0.5 text-[9px] font-semibold uppercase leading-none">{locale}</span>
    </Button>
  );
}
